using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using SentinelGate.Application.DTOs;
using SentinelGate.Application.Interfaces;
using SentinelGate.Domain.Entities;
using SentinelGate.Infrastructure.Data;

namespace SentinelGate.Infrastructure.Security;

/// <summary>
/// Tamper-evident append-only audit logger using a SHA-256 cryptographic hash chain.
/// Each entry commits to the previous entry's hash, allowing full chain integrity verification.
/// </summary>
public sealed class HashChainedAuditLogger(SentinelGateDbContext dbContext) : IAuditLogger
{
    public const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";
    private static readonly SemaphoreSlim ChainLock = new(1, 1);

    public async Task LogAsync(
        string actor,
        string action,
        string resource,
        string details,
        CancellationToken cancellationToken = default)
    {
        await ChainLock.WaitAsync(cancellationToken);
        try
        {
            var lastEntry = await dbContext.AuditLogs
                .AsNoTracking()
                .OrderByDescending(e => e.Id)
                .FirstOrDefaultAsync(cancellationToken);

            var previousHash = lastEntry?.EntryHash ?? GenesisHash;
            var timestamp = DateTimeOffset.UtcNow;

            var entry = new AuditLogEntry
            {
                TimestampUtc = timestamp,
                Actor = actor,
                Action = action,
                Resource = resource,
                Details = details,
                PreviousHash = previousHash,
                EntryHash = ComputeEntryHash(previousHash, timestamp, actor, action, resource, details)
            };

            dbContext.AuditLogs.Add(entry);
            await dbContext.SaveChangesAsync(cancellationToken);
        }
        finally
        {
            ChainLock.Release();
        }
    }

    public async Task<IReadOnlyList<AuditLogEntry>> GetRecentAsync(int take = 100, CancellationToken cancellationToken = default)
    {
        return await dbContext.AuditLogs
            .AsNoTracking()
            .OrderByDescending(e => e.Id)
            .Take(Math.Clamp(take, 1, 500))
            .ToListAsync(cancellationToken);
    }

    public async Task<AuditVerificationResult> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default)
    {
        var entries = await dbContext.AuditLogs
            .AsNoTracking()
            .OrderBy(e => e.Id)
            .ToListAsync(cancellationToken);

        if (entries.Count == 0)
        {
            return new AuditVerificationResult(true, 0, null, "Audit log is empty (valid genesis state).");
        }

        var expectedPrevious = GenesisHash;

        foreach (var entry in entries)
        {
            if (!string.Equals(entry.PreviousHash, expectedPrevious, StringComparison.Ordinal))
            {
                return new AuditVerificationResult(
                    false,
                    entries.Count,
                    entry.Id,
                    $"Chain linkage broken at entry #{entry.Id}: previous hash mismatch.");
            }

            var recomputed = ComputeEntryHash(
                entry.PreviousHash,
                entry.TimestampUtc,
                entry.Actor,
                entry.Action,
                entry.Resource,
                entry.Details);

            if (!string.Equals(entry.EntryHash, recomputed, StringComparison.Ordinal))
            {
                return new AuditVerificationResult(
                    false,
                    entries.Count,
                    entry.Id,
                    $"Cryptographic tamper detected at entry #{entry.Id}: payload hash mismatch.");
            }

            expectedPrevious = entry.EntryHash;
        }

        return new AuditVerificationResult(
            true,
            entries.Count,
            null,
            $"All {entries.Count} audit entries verified cryptographically intact (SHA-256 chain valid).");
    }

    public static string ComputeEntryHash(
        string previousHash,
        DateTimeOffset timestampUtc,
        string actor,
        string action,
        string resource,
        string details)
    {
        var canonical = $"{previousHash}|{timestampUtc.UtcDateTime:O}|{actor}|{action}|{resource}|{details}";
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }
}
