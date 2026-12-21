using SentinelGate.Application.DTOs;
using SentinelGate.Domain.Entities;
using SentinelGate.Domain.Enums;

namespace SentinelGate.Application.Interfaces;

public interface ISecurityScanner
{
    string Name { get; }
    bool Supports(TargetType targetType);
    Task<ScannerExecutionResult> ScanAsync(ScanRequestContext context, CancellationToken cancellationToken = default);
}

public interface IOsvVulnerabilityClient
{
    Task<IReadOnlyDictionary<PackageDependency, IReadOnlyList<OsvVulnerability>>> QueryVulnerabilitiesAsync(
        IReadOnlyList<PackageDependency> dependencies,
        CancellationToken cancellationToken = default);
}

public interface IGitHubRepoDownloader
{
    /// <summary>
    /// Downloads and extracts a public GitHub repository archive into a temporary directory
    /// with Zip-Slip path traversal protection. Caller is responsible for deleting the returned directory.
    /// </summary>
    Task<string> DownloadToTempDirectoryAsync(string repositoryUrl, CancellationToken cancellationToken = default);
}

public interface IScanNotificationService
{
    Task NotifyProgressAsync(ScanProgressUpdate update, CancellationToken cancellationToken = default);
}

public interface IScanJobQueue
{
    ValueTask EnqueueAsync(Guid scanId, CancellationToken cancellationToken = default);
    ValueTask<Guid> DequeueAsync(CancellationToken cancellationToken = default);
}

public interface IAuditLogger
{
    Task LogAsync(string actor, string action, string resource, string details, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<AuditLogEntry>> GetRecentAsync(int take = 100, CancellationToken cancellationToken = default);
    Task<AuditVerificationResult> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default);
}

public interface IPasswordHasher
{
    (string Hash, string Salt) HashPassword(string password);
    bool VerifyPassword(string password, string storedHash, string storedSalt);
}

public sealed record CreatedApiKeyResult(ApiKeyRecord Record, string PlaintextKey);

public interface IApiKeyService
{
    Task<CreatedApiKeyResult> CreateKeyAsync(
        string name,
        UserRole role,
        string createdBy,
        int? expiresInDays = 90,
        CancellationToken cancellationToken = default);

    Task<ApiKeyRecord?> ValidateKeyAsync(string plaintextKey, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<ApiKeyRecord>> ListKeysAsync(CancellationToken cancellationToken = default);
    Task<bool> RevokeKeyAsync(Guid id, CancellationToken cancellationToken = default);
}

public interface IScanRepository
{
    Task<IReadOnlyList<ProjectTarget>> GetProjectsAsync(CancellationToken cancellationToken = default);
    Task<ProjectTarget?> GetProjectByIdAsync(Guid id, CancellationToken cancellationToken = default);
    Task<ProjectTarget> FindOrCreateProjectAsync(string name, TargetType targetType, string targetLocation, CancellationToken cancellationToken = default);
    Task<ProjectTarget> AddProjectAsync(ProjectTarget project, CancellationToken cancellationToken = default);
    Task DeleteProjectAsync(Guid id, CancellationToken cancellationToken = default);

    Task<IReadOnlyList<SecurityScan>> GetRecentScansAsync(int take = 25, CancellationToken cancellationToken = default);
    Task<SecurityScan?> GetScanWithFindingsAsync(Guid scanId, CancellationToken cancellationToken = default);
    Task<SecurityScan> CreateScanAsync(SecurityScan scan, CancellationToken cancellationToken = default);
    Task ApplyTriageCarryOverAndSaveAsync(SecurityScan scan, ProjectTarget project, CancellationToken cancellationToken = default);
    Task UpdateScanAsync(SecurityScan scan, CancellationToken cancellationToken = default);

    Task<SecurityFinding?> UpdateFindingTriageAsync(
        Guid findingId,
        FindingStatus status,
        string? note,
        string actor,
        CancellationToken cancellationToken = default);

    Task<DashboardSummary> GetDashboardSummaryAsync(CancellationToken cancellationToken = default);
}
