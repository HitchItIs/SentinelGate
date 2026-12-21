namespace SentinelGate.Domain.Enums;

public enum FindingSeverity
{
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
}

public enum FindingStatus
{
    Open = 0,
    InProgress = 1,
    Mitigated = 2,
    FalsePositive = 3,
    AcceptedRisk = 4
}

public enum ScanCategory
{
    SecretLeak = 0,
    VulnerableDependency = 1,
    StaticCodeAnalysis = 2,
    HttpSecurityHeaders = 3
}

public enum ScanStatus
{
    Queued = 0,
    Running = 1,
    Completed = 2,
    Failed = 3
}

public enum TargetType
{
    LocalDirectory = 0,
    HttpEndpoint = 1,
    DemoVulnerableLab = 2,
    GitRepository = 3
}

public enum UserRole
{
    Viewer = 0,
    Analyst = 1,
    Admin = 2
}
