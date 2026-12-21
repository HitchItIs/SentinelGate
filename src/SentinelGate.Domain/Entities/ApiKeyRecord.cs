using SentinelGate.Domain.Enums;

namespace SentinelGate.Domain.Entities;

/// <summary>
/// Scoped API key for sentinel-cli and CI/CD pipelines.
/// Only the SHA-256 hash and a non-sensitive display prefix are persisted; plaintext is revealed once on creation.
/// </summary>
public sealed class ApiKeyRecord
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public string KeyPrefix { get; set; } = string.Empty;
    public string KeyHash { get; set; } = string.Empty;
    public UserRole Role { get; set; } = UserRole.Analyst;
    public string CreatedBy { get; set; } = string.Empty;
    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? ExpiresAtUtc { get; set; }
    public DateTimeOffset? RevokedAtUtc { get; set; }
    public DateTimeOffset? LastUsedAtUtc { get; set; }

    public bool IsActive =>
        RevokedAtUtc is null && (!ExpiresAtUtc.HasValue || ExpiresAtUtc.Value > DateTimeOffset.UtcNow);
}
