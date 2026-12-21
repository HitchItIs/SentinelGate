using SentinelGate.Domain.Enums;

namespace SentinelGate.Domain.Entities;

public sealed class SecurityFinding
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid SecurityScanId { get; set; }
    public SecurityScan? SecurityScan { get; set; }

    public string RuleId { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public FindingSeverity Severity { get; set; }
    public ScanCategory Category { get; set; }
    public FindingStatus Status { get; set; } = FindingStatus.Open;

    public string? CweId { get; set; }
    public string? OwaspCategory { get; set; }
    public string? CveId { get; set; }

    public string Location { get; set; } = string.Empty;
    public int? LineNumber { get; set; }
    public string? RedactedSnippet { get; set; }
    public string Remediation { get; set; } = string.Empty;
    public string Fingerprint { get; set; } = string.Empty;
    public bool IsNew { get; set; } = true;

    public string? TriageNote { get; set; }
    public string? TriagedBy { get; set; }
    public DateTimeOffset? TriagedAtUtc { get; set; }
    public DateTimeOffset DetectedAtUtc { get; set; } = DateTimeOffset.UtcNow;

    public bool IsActiveRisk =>
        Status is FindingStatus.Open or FindingStatus.InProgress;
}
