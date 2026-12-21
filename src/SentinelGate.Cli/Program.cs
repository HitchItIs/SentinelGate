using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SentinelGate.Application;
using SentinelGate.Application.DTOs;
using SentinelGate.Application.Interfaces;
using SentinelGate.Application.Services;
using SentinelGate.Domain.Entities;
using SentinelGate.Domain.Enums;
using SentinelGate.Engines;
using SentinelGate.Infrastructure.External;

namespace SentinelGate.Cli;

internal sealed class ConsoleScanNotifier : IScanNotificationService
{
    public Task NotifyProgressAsync(ScanProgressUpdate update, CancellationToken cancellationToken = default)
    {
        Console.WriteLine($"[{update.ProgressPercent,3}%] {update.Phase}");
        return Task.CompletedTask;
    }
}

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            PrintUsage();
            return 0;
        }

        var command = args[0].ToLowerInvariant();
        var options = ParseOptions(args.Skip(1).ToArray());

        var services = new ServiceCollection();
        services.AddLogging(b => b.SetMinimumLevel(LogLevel.Warning).AddConsole());
        services.AddSentinelGateApplication(opts =>
        {
            opts.AllowPrivateNetworkTargets = true;
            opts.EnforcePathContainment = false;
        });
        services.AddSentinelGateEngines();
        services.AddSingleton<IScanNotificationService, ConsoleScanNotifier>();
        services.AddHttpClient<IOsvVulnerabilityClient, OsvApiClient>(c => c.Timeout = TimeSpan.FromSeconds(5));
        services.AddHttpClient<IGitHubRepoDownloader, GitHubArchiveDownloader>(c => c.Timeout = TimeSpan.FromSeconds(45));

        await using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ScanOrchestrator>();

        ProjectTarget target;
        switch (command)
        {
            case "scan":
                var dir = options.GetValueOrDefault("--path", Directory.GetCurrentDirectory());
                if (!Directory.Exists(dir))
                {
                    Console.Error.WriteLine($"Error: Directory '{dir}' does not exist.");
                    return 1;
                }

                target = new ProjectTarget
                {
                    Name = Path.GetFileName(Path.GetFullPath(dir)),
                    TargetType = TargetType.LocalDirectory,
                    TargetLocation = Path.GetFullPath(dir)
                };
                break;

            case "headers":
                if (!options.TryGetValue("--url", out var url) || string.IsNullOrWhiteSpace(url))
                {
                    Console.Error.WriteLine("Error: --url <https://...> is required for 'headers' command.");
                    return 1;
                }

                target = new ProjectTarget
                {
                    Name = url,
                    TargetType = TargetType.HttpEndpoint,
                    TargetLocation = url
                };
                break;

            case "github":
                if (!options.TryGetValue("--url", out var ghUrl) || string.IsNullOrWhiteSpace(ghUrl))
                {
                    Console.Error.WriteLine("Error: --url <https://github.com/owner/repo> is required for 'github' command.");
                    return 1;
                }

                target = new ProjectTarget
                {
                    Name = ghUrl.TrimEnd('/').Split('/').Last(),
                    TargetType = TargetType.GitRepository,
                    TargetLocation = ghUrl.Trim()
                };
                break;

            case "demo":
                target = new ProjectTarget
                {
                    Name = "Demo Vulnerable Microservice",
                    TargetType = TargetType.DemoVulnerableLab,
                    TargetLocation = "builtin://demo-lab"
                };
                break;

            default:
                Console.Error.WriteLine($"Unknown command '{command}'.");
                PrintUsage();
                return 1;
        }

        if (options.TryGetValue("--project", out var customProject) && !string.IsNullOrWhiteSpace(customProject))
        {
            target.Name = customProject.Trim();
        }

        var scan = new SecurityScan
        {
            ProjectTargetId = target.Id,
            ProjectTarget = target,
            TriggeredBy = "sentinel-cli"
        };

        Console.WriteLine($"SentinelGate CLI — Scanning '{target.Name}' ({target.TargetType})");
        Console.WriteLine(new string('-', 72));

        await orchestrator.ExecuteScanAsync(scan, target);

        Console.WriteLine(new string('-', 72));
        Console.WriteLine($"Result     : Grade {scan.SecurityGrade} ({scan.SecurityScore}/100)");
        Console.WriteLine($"Coverage   : {scan.FilesScanned} files scanned, {scan.RulesEvaluated} rules evaluated");
        Console.WriteLine($"Findings   : {scan.Findings.Count} total " +
                          $"(Critical: {scan.Findings.Count(f => f.Severity == FindingSeverity.Critical)}, " +
                          $"High: {scan.Findings.Count(f => f.Severity == FindingSeverity.High)}, " +
                          $"Medium: {scan.Findings.Count(f => f.Severity == FindingSeverity.Medium)}, " +
                          $"Low: {scan.Findings.Count(f => f.Severity == FindingSeverity.Low)})");

        foreach (var finding in scan.Findings.OrderByDescending(f => f.Severity))
        {
            var loc = finding.LineNumber.HasValue ? $"{finding.Location}:{finding.LineNumber}" : finding.Location;
            Console.WriteLine($"  [{finding.Severity,-8}] {finding.RuleId,-12} {finding.Title} -> {loc}");
        }

        if (options.TryGetValue("--sarif", out var sarifPath) && !string.IsNullOrWhiteSpace(sarifPath))
        {
            var sarif = SarifReportExporter.Export(scan, target.Name);
            await File.WriteAllTextAsync(sarifPath, sarif);
            Console.WriteLine($"SARIF 2.1.0 report written to: {Path.GetFullPath(sarifPath)}");
        }

        if (options.TryGetValue("--html", out var htmlPath) && !string.IsNullOrWhiteSpace(htmlPath))
        {
            var html = HtmlReportExporter.Export(scan, target.Name);
            await File.WriteAllTextAsync(htmlPath, html);
            Console.WriteLine($"HTML executive report written to: {Path.GetFullPath(htmlPath)}");
        }

        if (options.TryGetValue("--upload", out var serverUrl) && !string.IsNullOrWhiteSpace(serverUrl))
        {
            var apiKey = options.GetValueOrDefault("--api-key")
                ?? Environment.GetEnvironmentVariable("SENTINELGATE_API_KEY");

            if (string.IsNullOrWhiteSpace(apiKey))
            {
                Console.Error.WriteLine("Upload error: provide --api-key <key> or set SENTINELGATE_API_KEY.");
                return 1;
            }

            var uploaded = await UploadScanToServerAsync(serverUrl.TrimEnd('/'), apiKey, target, scan);
            if (!uploaded)
            {
                return 1;
            }
        }

        if (scan.Status == ScanStatus.Failed)
        {
            Console.Error.WriteLine($"Scan failed: {scan.ErrorMessage}");
            return 1;
        }

        if (options.TryGetValue("--fail-on", out var failOnRaw) &&
            Enum.TryParse<FindingSeverity>(failOnRaw, ignoreCase: true, out var threshold))
        {
            var violations = scan.Findings.Count(f => f.IsActiveRisk && f.Severity >= threshold);
            if (violations > 0)
            {
                Console.Error.WriteLine($"Policy gate FAILED: {violations} finding(s) at or above '{threshold}' severity.");
                return 2;
            }

            Console.WriteLine($"Policy gate PASSED: zero findings at or above '{threshold}' severity.");
        }

        return 0;
    }

    private static Dictionary<string, string> ParseOptions(string[] args)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i].StartsWith("--", StringComparison.Ordinal) && i + 1 < args.Length)
            {
                map[args[i]] = args[i + 1];
                i++;
            }
        }

        return map;
    }

    private static async Task<bool> UploadScanToServerAsync(
        string serverBaseUrl,
        string apiKey,
        ProjectTarget target,
        SecurityScan scan)
    {
        using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
        client.DefaultRequestHeaders.Add("X-Api-Key", apiKey);

        var payload = new
        {
            projectName = target.Name,
            targetType = target.TargetType.ToString(),
            targetLocation = target.TargetLocation,
            filesScanned = scan.FilesScanned,
            rulesEvaluated = scan.RulesEvaluated,
            findings = scan.Findings.Select(f => new
            {
                ruleId = f.RuleId,
                title = f.Title,
                description = f.Description,
                severity = f.Severity.ToString(),
                category = f.Category.ToString(),
                location = f.Location,
                lineNumber = f.LineNumber,
                redactedSnippet = f.RedactedSnippet,
                remediation = f.Remediation,
                fingerprint = f.Fingerprint,
                cweId = f.CweId,
                owaspCategory = f.OwaspCategory,
                cveId = f.CveId
            }).ToList()
        };

        try
        {
            using var response = await client.PostAsJsonAsync($"{serverBaseUrl}/api/v1/scans/ingest", payload);
            var body = await response.Content.ReadAsStringAsync();

            if (!response.IsSuccessStatusCode)
            {
                Console.Error.WriteLine($"Server upload failed ({(int)response.StatusCode}): {body}");
                return false;
            }

            using var doc = JsonDocument.Parse(body);
            var dashPath = doc.RootElement.TryGetProperty("dashboardUrl", out var urlProp)
                ? urlProp.GetString()
                : "/scans";
            var serverGrade = doc.RootElement.TryGetProperty("securityGrade", out var gradeProp)
                ? gradeProp.GetString()
                : scan.SecurityGrade;

            Console.WriteLine($"Uploaded to SentinelGate server: {serverBaseUrl}{dashPath} (Server Grade: {serverGrade})");
            return true;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Failed to upload scan to {serverBaseUrl}: {ex.Message}");
            return false;
        }
    }

    private static void PrintUsage()
    {
        Console.WriteLine("""
            SentinelGate CLI — DevSecOps Security Posture & CI Gate

            Usage:
              sentinel-cli scan --path <directory> [--project <name>] [--fail-on Critical|High|Medium|Low] [--sarif out.sarif] [--html out.html] [--upload http://localhost:5000 --api-key sg_live_...]
              sentinel-cli headers --url <https://target> [--fail-on High] [--sarif out.sarif] [--upload http://localhost:5000 --api-key sg_live_...]
              sentinel-cli demo [--sarif demo.sarif] [--html demo.html] [--upload http://localhost:5000 --api-key sg_live_...]

            Exit Codes:
              0  Scan succeeded and passed policy gate
              1  Invalid arguments, execution error, or server upload failure
              2  Policy gate failed (findings >= --fail-on threshold)
            """);
    }
}
