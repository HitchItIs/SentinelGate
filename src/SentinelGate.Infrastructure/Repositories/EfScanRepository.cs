using Microsoft.EntityFrameworkCore;
using SentinelGate.Application.DTOs;
using SentinelGate.Application.Interfaces;
using SentinelGate.Domain.Entities;
using SentinelGate.Domain.Enums;
using SentinelGate.Domain.Services;
using SentinelGate.Infrastructure.Data;

namespace SentinelGate.Infrastructure.Repositories;

public sealed class EfScanRepository(SentinelGateDbContext dbContext) : IScanRepository
{
    public async Task<IReadOnlyList<ProjectTarget>> GetProjectsAsync(CancellationToken cancellationToken = default)
    {
        var projects = await dbContext.Projects
            .AsNoTracking()
            .ToListAsync(cancellationToken);

        return projects
            .OrderByDescending(p => p.LastScannedAtUtc ?? p.CreatedAtUtc)
            .ToList();
    }

    public async Task<ProjectTarget?> GetProjectByIdAsync(Guid id, CancellationToken cancellationToken = default)
    {
        var project = await dbContext.Projects
            .Include(p => p.Scans)
            .FirstOrDefaultAsync(p => p.Id == id, cancellationToken);

        if (project is not null)
        {
            project.Scans = project.Scans
                .OrderByDescending(s => s.QueuedAtUtc)
                .Take(10)
                .ToList();
        }

        return project;
    }

    public async Task<ProjectTarget> FindOrCreateProjectAsync(
        string name,
        TargetType targetType,
        string targetLocation,
        CancellationToken cancellationToken = default)
    {
        var normalizedName = name.Trim();
        var existing = await dbContext.Projects
            .FirstOrDefaultAsync(p => p.Name.ToLower() == normalizedName.ToLower(), cancellationToken);

        if (existing is not null)
        {
            return existing;
        }

        var created = new ProjectTarget
        {
            Name = normalizedName,
            Description = $"Auto-registered from sentinel-cli ({targetType}).",
            TargetType = targetType,
            TargetLocation = targetLocation.Trim()
        };

        dbContext.Projects.Add(created);
        await dbContext.SaveChangesAsync(cancellationToken);
        return created;
    }

    public async Task<ProjectTarget> AddProjectAsync(ProjectTarget project, CancellationToken cancellationToken = default)
    {
        dbContext.Projects.Add(project);
        await dbContext.SaveChangesAsync(cancellationToken);
        return project;
    }

    public async Task DeleteProjectAsync(Guid id, CancellationToken cancellationToken = default)
    {
        var project = await dbContext.Projects.FindAsync([id], cancellationToken);
        if (project is not null)
        {
            dbContext.Projects.Remove(project);
            await dbContext.SaveChangesAsync(cancellationToken);
        }
    }

    public async Task<IReadOnlyList<SecurityScan>> GetRecentScansAsync(int take = 25, CancellationToken cancellationToken = default)
    {
        var scans = await dbContext.Scans
            .AsNoTracking()
            .Include(s => s.ProjectTarget)
            .Include(s => s.Findings)
            .ToListAsync(cancellationToken);

        return scans
            .OrderByDescending(s => s.QueuedAtUtc)
            .Take(Math.Clamp(take, 1, 100))
            .ToList();
    }

    public async Task<SecurityScan?> GetScanWithFindingsAsync(Guid scanId, CancellationToken cancellationToken = default)
    {
        return await dbContext.Scans
            .Include(s => s.ProjectTarget)
            .Include(s => s.Findings)
            .FirstOrDefaultAsync(s => s.Id == scanId, cancellationToken);
    }

    public async Task<SecurityScan> CreateScanAsync(SecurityScan scan, CancellationToken cancellationToken = default)
    {
        dbContext.Scans.Add(scan);
        await dbContext.SaveChangesAsync(cancellationToken);
        return scan;
    }

    /// <summary>
    /// Compares incoming findings against the project's previous completed scan by deterministic SHA-256 Fingerprint:
    /// marks returning findings (IsNew = false) and automatically carries over FalsePositive / AcceptedRisk triage decisions,
    /// then recalculates the scan and project posture scores.
    /// </summary>
    public async Task ApplyTriageCarryOverAndSaveAsync(
        SecurityScan scan,
        ProjectTarget project,
        CancellationToken cancellationToken = default)
    {
        var completedScans = await dbContext.Scans
            .AsNoTracking()
            .Where(s => s.ProjectTargetId == project.Id &&
                        s.Id != scan.Id &&
                        s.Status == ScanStatus.Completed)
            .Select(s => new { s.Id, s.CompletedAtUtc })
            .ToListAsync(cancellationToken);

        var previousScanId = completedScans
            .OrderByDescending(s => s.CompletedAtUtc)
            .Select(s => (Guid?)s.Id)
            .FirstOrDefault();

        if (previousScanId.HasValue)
        {
            var previousFindings = await dbContext.Findings
                .AsNoTracking()
                .Where(f => f.SecurityScanId == previousScanId.Value)
                .ToListAsync(cancellationToken);

            var prevByFingerprint = previousFindings
                .GroupBy(f => f.Fingerprint, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

            foreach (var finding in scan.Findings)
            {
                if (!prevByFingerprint.TryGetValue(finding.Fingerprint, out var prior))
                {
                    finding.IsNew = true;
                    continue;
                }

                finding.IsNew = false;

                if (prior.Status is FindingStatus.FalsePositive or FindingStatus.AcceptedRisk)
                {
                    finding.Status = prior.Status;
                    finding.TriageNote = string.IsNullOrWhiteSpace(prior.TriageNote)
                        ? $"Carried over ({prior.Status}) from previous scan."
                        : prior.TriageNote;
                    finding.TriagedBy = prior.TriagedBy;
                    finding.TriagedAtUtc = prior.TriagedAtUtc;
                }
            }
        }

        if (scan.Status == ScanStatus.Completed)
        {
            var recalculated = SecurityScoreCalculator.Calculate(scan.Findings);
            scan.SecurityScore = recalculated.Score;
            scan.SecurityGrade = recalculated.Grade;
            project.LatestScore = recalculated.Score;
            project.LatestGrade = recalculated.Grade;
            project.LastScannedAtUtc = scan.CompletedAtUtc ?? DateTimeOffset.UtcNow;
        }

        await dbContext.SaveChangesAsync(cancellationToken);
    }

    public async Task UpdateScanAsync(SecurityScan scan, CancellationToken cancellationToken = default)
    {
        await dbContext.SaveChangesAsync(cancellationToken);
    }

    public async Task<SecurityFinding?> UpdateFindingTriageAsync(
        Guid findingId,
        FindingStatus status,
        string? note,
        string actor,
        CancellationToken cancellationToken = default)
    {
        var finding = await dbContext.Findings
            .Include(f => f.SecurityScan)
            .ThenInclude(s => s!.Findings)
            .Include(f => f.SecurityScan)
            .ThenInclude(s => s!.ProjectTarget)
            .FirstOrDefaultAsync(f => f.Id == findingId, cancellationToken);

        if (finding is null)
        {
            return null;
        }

        finding.Status = status;
        finding.TriageNote = note?.Trim();
        finding.TriagedBy = actor;
        finding.TriagedAtUtc = DateTimeOffset.UtcNow;

        if (finding.SecurityScan is not null)
        {
            var recalculated = SecurityScoreCalculator.Calculate(finding.SecurityScan.Findings);
            finding.SecurityScan.SecurityScore = recalculated.Score;
            finding.SecurityScan.SecurityGrade = recalculated.Grade;

            if (finding.SecurityScan.ProjectTarget is not null)
            {
                finding.SecurityScan.ProjectTarget.LatestScore = recalculated.Score;
                finding.SecurityScan.ProjectTarget.LatestGrade = recalculated.Grade;
            }
        }

        await dbContext.SaveChangesAsync(cancellationToken);
        return finding;
    }

    public async Task<DashboardSummary> GetDashboardSummaryAsync(CancellationToken cancellationToken = default)
    {
        var projects = await dbContext.Projects.AsNoTracking().ToListAsync(cancellationToken);
        var totalScans = await dbContext.Scans.CountAsync(cancellationToken);

        // Compute active findings across the latest completed scan of each project
        var completedScans = await dbContext.Scans
            .AsNoTracking()
            .Where(s => s.Status == ScanStatus.Completed)
            .Select(s => new { s.Id, s.ProjectTargetId, s.CompletedAtUtc })
            .ToListAsync(cancellationToken);

        var latestScanIds = completedScans
            .GroupBy(s => s.ProjectTargetId)
            .Select(g => g.OrderByDescending(x => x.CompletedAtUtc).Select(x => x.Id).First())
            .ToList();

        var activeFindings = await dbContext.Findings
            .AsNoTracking()
            .Where(f => latestScanIds.Contains(f.SecurityScanId) &&
                        (f.Status == FindingStatus.Open || f.Status == FindingStatus.InProgress))
            .ToListAsync(cancellationToken);

        var scoredProjects = projects.Where(p => p.LatestScore.HasValue).ToList();
        var avgScore = scoredProjects.Count > 0
            ? (int)Math.Round(scoredProjects.Average(p => p.LatestScore!.Value))
            : 100;

        var avgGrade = avgScore switch
        {
            >= 95 => "A+",
            >= 90 => "A",
            >= 80 => "B",
            >= 70 => "C",
            >= 60 => "D",
            _ => "F"
        };

        return new DashboardSummary(
            TotalProjects: projects.Count,
            TotalScans: totalScans,
            ActiveCriticalFindings: activeFindings.Count(f => f.Severity == FindingSeverity.Critical),
            ActiveHighFindings: activeFindings.Count(f => f.Severity == FindingSeverity.High),
            ActiveMediumFindings: activeFindings.Count(f => f.Severity == FindingSeverity.Medium),
            ActiveLowFindings: activeFindings.Count(f => f.Severity == FindingSeverity.Low),
            AverageSecurityScore: avgScore,
            AverageSecurityGrade: avgGrade);
    }
}
