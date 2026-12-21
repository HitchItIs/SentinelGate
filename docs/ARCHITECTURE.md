# SentinelGate Architecture Guide

SentinelGate is organized as a **Clean Architecture** .NET 10 solution (`SentinelGate.slnx`) containing **6 runtime projects** (`Domain`, `Application`, `Engines`, `Infrastructure`, `Web`, `Cli`) and **2 automated test projects** (`UnitTests`, `IntegrationTests`) — **8 projects total**, with strict layer boundaries enforced automatically in CI by [`ArchitectureBoundaryTests`](../tests/SentinelGate.UnitTests/ArchitectureBoundaryTests.cs).

## 1. Layer Dependency Graph (Enforced by Automated Tests)

```mermaid
flowchart TB
    WEB["SentinelGate.Web\nBlazor Interactive Server + SignalR\nMinimal API + Dual Auth (Cookie & X-Api-Key)"]
    CLI["SentinelGate.Cli (sentinel-cli)\nDevSecOps CI Policy Gate + --upload"]
    ENG["SentinelGate.Engines\nRoslyn AST SAST + Secret + OSV CVE + HTTP Headers"]
    APP["SentinelGate.Application\nOrchestrator, TargetValidationGuard, Exporters, Contracts"]
    INF["SentinelGate.Infrastructure\nEF Core SQLite + Migrations, PBKDF2, SHA-256 Keys & Audit\nOsvApiClient, GitHubArchiveDownloader, Channel Worker"]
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

### Enforced Boundary Invariants
1. **`SentinelGate.Domain`** has **zero** NuGet or sibling project dependencies.
2. **`SentinelGate.Application`** depends **only** on `Domain` (never on `Engines`, `Infrastructure`, `Web`, `Cli`, EF Core, or Roslyn).
3. **`SentinelGate.Engines`** isolates Roslyn (`Microsoft.CodeAnalysis.CSharp`) and scanner engines; it depends on `Application` and never on `Infrastructure`, `Web`, or EF Core.
4. **`SentinelGate.Infrastructure`** implements persistence, external HTTP clients, and crypto services; it depends on `Application` and never on `Engines`, `Web`, or `Cli`.
5. **`SentinelGate.Web`** endpoints and Blazor components **never** touch `SentinelGateDbContext` directly — authentication delegates through `IUserAuthenticationService` and all data access goes through `Application` contracts (verified by reflection test in `SentinelGate.IntegrationTests`). `Web` and `Cli` are composition roots that wire `Application` + `Engines` + `Infrastructure` via DI.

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

    U->>W: POST /api/v1/scans (or UI click)
    W->>DB: Create SecurityScan (Status=Queued)
    W->>Q: EnqueueAsync(scanId)
    W-->>U: 202 Accepted
    B->>Q: DequeueAsync()
    B->>O: ExecuteScanAsync()
    O->>O: TargetValidationGuard (SSRF / Path / GitHub URL check)
    O->>O: Run Secret, Roslyn AST, OSV CVE, HTTP Scanners
    O-->>U: SignalR + Blazor live progress stream
    B->>DB: ApplyTriageCarryOverAndSaveAsync()
    Note over DB: Matches Fingerprints vs previous scan,<br/>tags NEW vs RETURNING, preserves FalsePositive/AcceptedRisk
    B->>DB: Append SHA-256 Hash-Chained Audit Entry
```

---

## 3. Dual Authentication, Reverse-Proxy TLS & Audit Chain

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

- **Reverse-Proxy TLS:** `Program.cs` enables `UseForwardedHeaders()` (`X-Forwarded-For`, `X-Forwarded-Proto`) so TLS-terminating proxies activate `Secure` cookies and `HSTS`. See [SECURITY.md](../SECURITY.md) for deployment hardening and audit-chain threat boundaries.
- **Offline / Air-Gap Resilience:** Local repository scans, Roslyn SAST, secret entropy scanning, and the built-in offline CVE catalog run with zero internet access. Live OSV.dev enrichment (6s timeout) degrades gracefully to the offline catalog on network failure or rate limiting; public GitHub archive downloads and external HTTP header audits require outbound HTTPS.
