using SentinelGate.Domain.Enums;

namespace SentinelGate.Domain.Entities;

public sealed class SecurityScan
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ProjectTargetId { get; set; }
    public ProjectTarget? ProjectTarget { get; set; }

    public ScanStatus Status { get; set; } = ScanStatus.Queued;
    public string TriggeredBy { get; set; } = "system";
    public DateTimeOffset QueuedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? StartedAtUtc { get; set; }
    public DateTimeOffset? CompletedAtUtc { get; set; }

    public int FilesScanned { get; set; }
    public int RulesEvaluated { get; set; }
    public int SecurityScore { get; set; } = 100;
    public string SecurityGrade { get; set; } = "A+";
    public string? ErrorMessage { get; set; }

    public List<SecurityFinding> Findings { get; set; } = [];

    public TimeSpan? Duration =>
        StartedAtUtc.HasValue && CompletedAtUtc.HasValue
            ? CompletedAtUtc.Value - StartedAtUtc.Value
            : null;
}
