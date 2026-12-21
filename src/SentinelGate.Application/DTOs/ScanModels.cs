using SentinelGate.Domain.Enums;

namespace SentinelGate.Application.DTOs;

public sealed record ScanRequestContext(
    Guid ScanId,
    string ProjectName,
    TargetType TargetType,
    string TargetLocation,
    bool EnableOfflineFallback = true);

public sealed record ScannerExecutionResult(
    string ScannerName,
    int FilesScanned,
    int RulesEvaluated,
    IReadOnlyList<DetectedFinding> Findings);

public sealed record DetectedFinding(
    string RuleId,
    string Title,
    string Description,
    FindingSeverity Severity,
    ScanCategory Category,
    string Location,
    int? LineNumber,
    string? RedactedSnippet,
    string Remediation,
    string? CweId = null,
    string? OwaspCategory = null,
    string? CveId = null);

public sealed record ScanProgressUpdate(
    Guid ScanId,
    string ProjectName,
    ScanStatus Status,
    string Phase,
    int ProgressPercent,
    int FindingsSoFar,
    int? SecurityScore = null,
    string? SecurityGrade = null);

public sealed record PackageDependency(
    string Ecosystem,
    string Name,
    string Version,
    string SourceFile,
    int? LineNumber);

public sealed record OsvVulnerability(
    string Id,
    string Summary,
    FindingSeverity Severity,
    string? FixedVersion,
    string? ReferenceUrl);

public sealed record AuditVerificationResult(
    bool IsValid,
    int TotalEntries,
    long? BrokenAtEntryId,
    string Message);

public sealed record DashboardSummary(
    int TotalProjects,
    int TotalScans,
    int ActiveCriticalFindings,
    int ActiveHighFindings,
    int ActiveMediumFindings,
    int ActiveLowFindings,
    int AverageSecurityScore,
    string AverageSecurityGrade);
