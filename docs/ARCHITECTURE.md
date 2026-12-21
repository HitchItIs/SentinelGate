# SentinelGate Architecture Guide

SentinelGate is engineered as a **Clean Architecture** .NET 10 platform with a dedicated plug-in analysis library (`SentinelGate.Engines`), strict dependency inversion, Dual Auth, and tamper-evident auditability.

## 1. Layer Dependency Rules

```mermaid
flowchart TB
    WEB["SentinelGate.Web\nBlazor Interactive Server + Minimal API + SignalR"]
    CLI["SentinelGate.Cli\nDevSecOps CI Policy Gate + --upload"]
    ENG["SentinelGate.Engines\nRoslyn SyntaxTree SAST + Secret + OSV CVE + HTTP Headers"]
    APP["SentinelGate.Application\nOrchestrator, TargetValidationGuard, Exporters, Contracts"]
    INF["SentinelGate.Infrastructure\nEF Core SQLite + Migrations, PBKDF2, SHA-256 Audit, OSV Client, Channels"]
    DOM["SentinelGate.Domain\nZero Dependencies: Entities, Enums, SecurityScoreCalculator"]

    WEB --> APP
    WEB --> ENG
    WEB --> INF
    CLI --> APP
    CLI --> ENG
    CLI --> INF
    ENG --> APP
    INF --> APP
    APP --> DOM
```

- **`SentinelGate.Domain`** has **zero NuGet dependencies**. All core entities and the weighted posture scoring rules live here.
- **`SentinelGate.Application`** defines pure contracts (`ISecurityScanner`, `IScanRepository`, `IAuditLogger`, `IApiKeyService`, `ITargetValidationGuard`), the `ScanOrchestrator`, and SARIF/HTML exporters.
- **`SentinelGate.Engines`** isolates Roslyn (`Microsoft.CodeAnalysis.CSharp`) and scanner implementations so heavy analyzer packages never leak into `Domain` or `Application`.
- **`SentinelGate.Infrastructure`** owns SQLite + EF Core Migrations, `System.Threading.Channels` background workers, PBKDF2-SHA512 hashing, SHA-256 API key validation, the SHA-256 hash-chained audit ledger, and the typed `OsvApiClient`.

---

## 2. Asynchronous Scan & Fingerprint Carry-Over Flow

```mermaid
sequenceDiagram
    participant U as Analyst (Browser)
    participant W as SentinelGate.Web
    participant Q as Channel<Guid> Queue
    participant B as ScanBackgroundWorker
    participant O as ScanOrchestrator + Engines
    participant DB as SQLite (EF Core)

    U->>W: POST /api/v1/scans (or Dashboard click)
    W->>DB: Create SecurityScan (Status=Queued)
    W->>Q: EnqueueAsync(scanId)
    W-->>U: 202 Accepted
    B->>Q: DequeueAsync()
    B->>O: ExecuteScanAsync()
    O->>O: TargetValidationGuard (SSRF & Path check)
    O->>O: Run Secret, Roslyn AST, OSV CVE, HTTP Scanners
    O-->>U: SignalR + Blazor live progress updates
    B->>DB: ApplyTriageCarryOverAndSaveAsync()
    Note over DB: Matches Fingerprints vs previous scan,<br/>marks NEW vs RETURNING, preserves FalsePositive/AcceptedRisk
    B->>DB: Append SHA-256 Hash-Chained Audit Entry
```

---

## 3. Dual Authentication & Tamper-Evident Audit Chain

```mermaid
sequenceDiagram
    participant C as sentinel-cli / CI Pipeline
    participant M as DualAuth PolicyScheme
    participant K as ApiKeyService (SHA-256)
    participant A as HashChainedAuditLogger

    C->>M: POST /api/v1/scans/ingest + X-Api-Key: sg_live_...
    M->>K: ValidateKeyAsync(rawKey) -> SHA-256 lookup
    K-->>M: Active ApiKeyRecord (Role=Analyst)
    M->>A: LogAsync(actor="apikey:CI", action="CLI_SCAN_INGESTED")
    Note over A: EntryHash = SHA256(PrevHash | UtcTimestamp | Actor | Action | Resource | Details)
```
