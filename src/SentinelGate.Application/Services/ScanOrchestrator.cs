using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using SentinelGate.Application.DTOs;
using SentinelGate.Application.Interfaces;
using SentinelGate.Application.Security;
using SentinelGate.Domain.Entities;
using SentinelGate.Domain.Enums;
using SentinelGate.Domain.Services;

namespace SentinelGate.Application.Services;

/// <summary>
/// Coordinates pluggable ISecurityScanner engines, enforces SSRF/path guardrails,
/// normalizes and deduplicates findings, calculates posture scores, and broadcasts real-time progress.
/// </summary>
public sealed class ScanOrchestrator(
    IEnumerable<ISecurityScanner> scanners,
    ITargetValidationGuard targetGuard,
    IScanNotificationService notifier,
    ILogger<ScanOrchestrator> logger,
    IGitHubRepoDownloader? gitHubDownloader = null)
{
    public async Task<SecurityScan> ExecuteScanAsync(
        SecurityScan scan,
        ProjectTarget project,
        CancellationToken cancellationToken = default)
    {
        scan.Status = ScanStatus.Running;
        scan.StartedAtUtc = DateTimeOffset.UtcNow;
        scan.Findings.Clear();

        var validation = await targetGuard.ValidateAsync(project.TargetType, project.TargetLocation, cancellationToken);
        if (!validation.IsAllowed)
        {
            scan.Status = ScanStatus.Failed;
            scan.ErrorMessage = $"Target blocked by security policy: {validation.Reason}";
            scan.CompletedAtUtc = DateTimeOffset.UtcNow;
            await notifier.NotifyProgressAsync(
                new ScanProgressUpdate(scan.Id, project.Name, ScanStatus.Failed, scan.ErrorMessage, 100, 0),
                cancellationToken);
            return scan;
        }

        string? tempGitHubRoot = null;
        string effectiveLocation;

        try
        {
            if (project.TargetType == TargetType.DemoVulnerableLab)
            {
                effectiveLocation = SampleTargetGenerator.EnsureDemoLabDirectory(project.TargetLocation);
            }
            else if (project.TargetType == TargetType.GitRepository)
            {
                if (gitHubDownloader is null)
                {
                    throw new InvalidOperationException("GitHub repository downloader service is not configured.");
                }

                await notifier.NotifyProgressAsync(
                    new ScanProgressUpdate(scan.Id, project.Name, ScanStatus.Running, "Downloading GitHub repository archive...", 8, 0),
                    cancellationToken);

                effectiveLocation = await gitHubDownloader.DownloadToTempDirectoryAsync(project.TargetLocation, cancellationToken);
                tempGitHubRoot = Directory.GetParent(effectiveLocation)?.FullName ?? effectiveLocation;
            }
            else
            {
                effectiveLocation = project.TargetLocation;
            }

            var activeScanners = scanners.Where(s => s.Supports(project.TargetType)).ToList();
            var requestContext = new ScanRequestContext(
                scan.Id,
                project.Name,
                project.TargetType,
                effectiveLocation);

            await notifier.NotifyProgressAsync(
                new ScanProgressUpdate(scan.Id, project.Name, ScanStatus.Running, "Initializing security engines...", 12, 0),
                cancellationToken);

            var totalFiles = 0;
            var totalRules = 0;
            var seenFingerprints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (var index = 0; index < activeScanners.Count; index++)
            {
                var scanner = activeScanners[index];
                var progress = 15 + (int)((index / (double)Math.Max(1, activeScanners.Count)) * 75);

                await notifier.NotifyProgressAsync(
                    new ScanProgressUpdate(
                        scan.Id,
                        project.Name,
                        ScanStatus.Running,
                        $"Running {scanner.Name}...",
                        progress,
                        scan.Findings.Count),
                    cancellationToken);

                var result = await scanner.ScanAsync(requestContext, cancellationToken);
                totalFiles = Math.Max(totalFiles, result.FilesScanned);
                totalRules += result.RulesEvaluated;

                foreach (var detected in result.Findings)
                {
                    var fingerprint = ComputeFingerprint(detected.RuleId, detected.Location, detected.LineNumber, detected.CveId);
                    if (!seenFingerprints.Add(fingerprint))
                    {
                        continue;
                    }

                    scan.Findings.Add(new SecurityFinding
                    {
                        SecurityScanId = scan.Id,
                        RuleId = detected.RuleId,
                        Title = detected.Title,
                        Description = detected.Description,
                        Severity = detected.Severity,
                        Category = detected.Category,
                        Status = FindingStatus.Open,
                        CweId = detected.CweId,
                        OwaspCategory = detected.OwaspCategory,
                        CveId = detected.CveId,
                        Location = detected.Location,
                        LineNumber = detected.LineNumber,
                        RedactedSnippet = detected.RedactedSnippet,
                        Remediation = detected.Remediation,
                        Fingerprint = fingerprint,
                        DetectedAtUtc = DateTimeOffset.UtcNow
                    });
                }
            }

            var scoreResult = SecurityScoreCalculator.Calculate(scan.Findings);
            scan.FilesScanned = totalFiles;
            scan.RulesEvaluated = totalRules;
            scan.SecurityScore = scoreResult.Score;
            scan.SecurityGrade = scoreResult.Grade;
            scan.Status = ScanStatus.Completed;
            scan.CompletedAtUtc = DateTimeOffset.UtcNow;

            project.LastScannedAtUtc = scan.CompletedAtUtc;
            project.LatestScore = scan.SecurityScore;
            project.LatestGrade = scan.SecurityGrade;

            await notifier.NotifyProgressAsync(
                new ScanProgressUpdate(
                    scan.Id,
                    project.Name,
                    ScanStatus.Completed,
                    $"Scan completed — Grade {scan.SecurityGrade} ({scan.SecurityScore}/100)",
                    100,
                    scan.Findings.Count,
                    scan.SecurityScore,
                    scan.SecurityGrade),
                cancellationToken);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Security scan {ScanId} failed for target {Target}", scan.Id, project.Name);
            scan.Status = ScanStatus.Failed;
            scan.ErrorMessage = ex.Message;
            scan.CompletedAtUtc = DateTimeOffset.UtcNow;

            await notifier.NotifyProgressAsync(
                new ScanProgressUpdate(
                    scan.Id,
                    project.Name,
                    ScanStatus.Failed,
                    $"Scan failed: {ex.Message}",
                    100,
                    scan.Findings.Count),
                cancellationToken);
        }
        finally
        {
            if (!string.IsNullOrWhiteSpace(tempGitHubRoot) && Directory.Exists(tempGitHubRoot))
            {
                try { Directory.Delete(tempGitHubRoot, recursive: true); } catch { /* best-effort cleanup */ }
            }
        }

        return scan;
    }

    private static string ComputeFingerprint(string ruleId, string location, int? lineNumber, string? cveId)
    {
        var raw = $"{ruleId}|{location}|{lineNumber?.ToString() ?? "0"}|{cveId ?? string.Empty}";
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(raw));
        return Convert.ToHexString(bytes)[..24].ToLowerInvariant();
    }
}
