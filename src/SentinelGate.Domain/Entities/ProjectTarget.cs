using SentinelGate.Domain.Enums;

namespace SentinelGate.Domain.Entities;

public sealed class ProjectTarget
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public TargetType TargetType { get; set; }
    public string TargetLocation { get; set; } = string.Empty;
    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastScannedAtUtc { get; set; }
    public int? LatestScore { get; set; }
    public string? LatestGrade { get; set; }

    public List<SecurityScan> Scans { get; set; } = [];
}
