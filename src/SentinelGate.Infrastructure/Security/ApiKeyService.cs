using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using SentinelGate.Application.Interfaces;
using SentinelGate.Domain.Entities;
using SentinelGate.Domain.Enums;
using SentinelGate.Infrastructure.Data;

namespace SentinelGate.Infrastructure.Security;

/// <summary>
/// Manages scoped API keys using cryptographic random tokens and SHA-256 hash-only storage.
/// </summary>
public sealed class ApiKeyService(SentinelGateDbContext dbContext) : IApiKeyService
{
    private const string PrefixMarker = "sg_live_";

    public async Task<CreatedApiKeyResult> CreateKeyAsync(
        string name,
        UserRole role,
        string createdBy,
        int? expiresInDays = 90,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);

        var randomBytes = RandomNumberGenerator.GetBytes(32);
        var tokenBody = Convert.ToBase64String(randomBytes)
            .Replace('+', '-')
            .Replace('/', '_')
            .TrimEnd('=');

        var plaintextKey = $"{PrefixMarker}{tokenBody}";
        var keyPrefix = plaintextKey[..Math.Min(16, plaintextKey.Length)];
        var keyHash = ComputeSha256Hex(plaintextKey);

        var record = new ApiKeyRecord
        {
            Name = name.Trim(),
            KeyPrefix = keyPrefix,
            KeyHash = keyHash,
            Role = role,
            CreatedBy = createdBy,
            CreatedAtUtc = DateTimeOffset.UtcNow,
            ExpiresAtUtc = expiresInDays is > 0
                ? DateTimeOffset.UtcNow.AddDays(expiresInDays.Value)
                : null
        };

        dbContext.ApiKeys.Add(record);
        await dbContext.SaveChangesAsync(cancellationToken);

        return new CreatedApiKeyResult(record, plaintextKey);
    }

    public async Task<ApiKeyRecord?> ValidateKeyAsync(string plaintextKey, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(plaintextKey) ||
            !plaintextKey.StartsWith(PrefixMarker, StringComparison.Ordinal))
        {
            return null;
        }

        var hash = ComputeSha256Hex(plaintextKey.Trim());
        var record = await dbContext.ApiKeys
            .FirstOrDefaultAsync(k => k.KeyHash == hash, cancellationToken);

        if (record is null || !record.IsActive)
        {
            return null;
        }

        record.LastUsedAtUtc = DateTimeOffset.UtcNow;
        await dbContext.SaveChangesAsync(cancellationToken);
        return record;
    }

    public async Task<IReadOnlyList<ApiKeyRecord>> ListKeysAsync(CancellationToken cancellationToken = default)
    {
        var keys = await dbContext.ApiKeys
            .AsNoTracking()
            .ToListAsync(cancellationToken);

        return keys
            .OrderByDescending(k => k.CreatedAtUtc)
            .ToList();
    }

    public async Task<bool> RevokeKeyAsync(Guid id, CancellationToken cancellationToken = default)
    {
        var record = await dbContext.ApiKeys.FindAsync([id], cancellationToken);
        if (record is null || record.RevokedAtUtc.HasValue)
        {
            return false;
        }

        record.RevokedAtUtc = DateTimeOffset.UtcNow;
        await dbContext.SaveChangesAsync(cancellationToken);
        return true;
    }

    public static string ComputeSha256Hex(string input)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(input));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }
}
