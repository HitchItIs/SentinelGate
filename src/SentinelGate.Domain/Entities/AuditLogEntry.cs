namespace SentinelGate.Domain.Entities;

/// <summary>
/// Append-only, cryptographically hash-chained audit log record.
/// Any retroactive tampering breaks the SHA-256 chain verification.
/// </summary>
public sealed class AuditLogEntry
{
    public long Id { get; set; }
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public string Actor { get; set; } = string.Empty;
    public string Action { get; set; } = string.Empty;
    public string Resource { get; set; } = string.Empty;
    public string Details { get; set; } = string.Empty;
    public string PreviousHash { get; set; } = string.Empty;
    public string EntryHash { get; set; } = string.Empty;
}
