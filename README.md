# SentinelGate — Self-Hosted AppSec & Vulnerability Posture Platform

![Status](https://img.shields.io/badge/Status-Work%20in%20Progress%20(Active%20Development)-f59e0b)
![.NET 10](https://img.shields.io/badge/.NET-10.0-512BD4?logo=dotnet&logoColor=white)
![C#](https://img.shields.io/badge/C%23-Clean%20Architecture-239120?logo=csharp&logoColor=white)
![ASP.NET Core Blazor](https://img.shields.io/badge/UI-Blazor%20Interactive%20Server-512BD4)
![Tests](https://img.shields.io/badge/Tests-xUnit%20%2B%20Integration-10b981)
![Docker](https://img.shields.io/badge/Docker-Non--Root%20Multi--Stage-2496ED?logo=docker&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-blue)

> **Work in Progress:** SentinelGate is under active development. The core Clean Architecture, Roslyn AST SAST engine, secret/CVE/HTTP header scanners, Dual Auth (`Cookie` + SHA-256 `X-Api-Key`), EF Core migrations, Blazor dashboard, CLI, and automated tests are live and passing — additional engines, expanded AI/SaaS secret rules, and UI/CI enhancements are actively being built.

**SentinelGate** is a self-hosted **Application Security (AppSec) & Vulnerability Posture Platform** built with **C# / .NET 10**, **ASP.NET Core Blazor**, **SignalR**, **Entity Framework Core (SQLite)**, and a standalone **DevSecOps CLI (`sentinel-cli`)**.

It combines **secret leak detection**, **C# static analysis (SAST)**, **live OSV.dev dependency CVE scanning**, **HTTP security header auditing**, **RBAC**, and a **cryptographically hash-chained audit trail** into one clean, zero-dependency-setup enterprise application.

---

## Key Features

| Capability | Details |
| :--- | :--- |
| **Secret & Credential Leak Scanner** | Detects AWS IAM keys, GitHub PATs, Stripe live keys, private keys, JWTs, Azure/GCP keys, embedded DB passwords, and high-entropy credential literals via **Shannon entropy** — with **automatic secret redaction** and `// sentinel-ignore` support. |
| **Roslyn C# SyntaxTree SAST Engine** | Parses C# files once with **`Microsoft.CodeAnalysis.CSharp`** and evaluates 9 modular **`IRoslynSecurityRule`** AST analyzers (SQL Injection, TLS bypass, weak crypto, insecure `Random`, Command Injection, unsafe deserialization, XXE, wildcard CORS, open redirects) — zero comment/string false positives. |
| **Dependency CVE Scanner (OSV.dev)** | Parses `.csproj` (NuGet), `package.json` (npm), and `requirements.txt` (PyPI) and queries Google's live **OSV.dev batch API**, backed by a deterministic offline CVE advisory fallback. |
| **HTTP Security Header Auditor** | Evaluates live HTTP/HTTPS targets for TLS, HSTS, CSP, `X-Content-Type-Options`, Clickjacking protection, `Referrer-Policy`, `Permissions-Policy`, server fingerprinting, and cookie hardening — with actionable ASP.NET Core remediation snippets. |
| **SSRF & Path-Traversal Self-Defense** | **`TargetValidationGuard`** resolves DNS prior to HTTP scanning to block cloud metadata (`169.254.169.254`), loopback, RFC1918, and IPv4-mapped IPv6 bypasses, plus canonical `AllowedScanRoots` directory containment. |
| **Dual Auth & CLI Upload** | **HttpOnly Cookies** (PBKDF2-SHA512 + RBAC) for the Blazor UI + **SHA-256 hashed scoped API keys** (`X-Api-Key`) with revocation for `sentinel-cli --upload` and CI/CD pipelines. |
| **Fingerprint Triage Carry-Over** | Matches findings across scans by deterministic SHA-256 `Fingerprint`, flagging **`NEW`** vs. **`RETURNING`** issues and automatically preserving `FalsePositive` / `AcceptedRisk` decisions. |
| **Tamper-Evident Audit Ledger** | Append-only **SHA-256 hash-chained** audit log with 1-click cryptographic chain verification to detect retroactive database tampering. |
| **SARIF 2.1.0, HTML & SVG Trends** | Inline SVG posture trend chart on the dashboard, GitHub Code Scanning–compatible **SARIF 2.1.0** export, and standalone executive HTML reports. |

---

## System Architecture

SentinelGate follows **Clean Architecture** with strict dependency inversion and pluggable `ISecurityScanner` modules:

```mermaid
flowchart TB
    UI["SentinelGate.Web\nBlazor Server + REST API + SignalR + Dual Auth"] --> APP["SentinelGate.Application\nScanOrchestrator + TargetValidationGuard + Exporters"]
    UI --> ENG["SentinelGate.Engines\nRoslyn AST SAST + Secret + OSV CVE + HTTP Headers"]
    CLI["SentinelGate.Cli\nCI Policy Gate + --upload"] --> APP
    CLI --> ENG
    ENG --> APP
    APP --> DOM["SentinelGate.Domain\nZero Dependencies: Entities + SecurityScoreCalculator"]
    INFRA["SentinelGate.Infrastructure\nEF Core Migrations + PBKDF2 + SHA-256 API Keys & Audit Chain"] --> APP
    UI --> INFRA
    INFRA --> DB[(SQLite Store)]
    INFRA --> OSV[(OSV.dev API)]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and the Architecture Decision Records in [docs/adr/](docs/adr/) for detailed sequence diagrams and engineering trade-offs.

---

## Quick Start

### Option 1: Run Locally in Development / Demo Mode

```bash
git clone https://github.com/HitchItIs/SentinelGate.git
cd SentinelGate
dotnet run --project src/SentinelGate.Web --environment Development
```

`appsettings.Development.json` opts into `SentinelGate:DemoMode = true`, which automatically runs EF Core SQLite migrations, seeds local demo RBAC accounts, and runs an initial scan of the **built-in Demo Vulnerable Microservice**.

### Seeded Accounts (Development / `DemoMode=true` Only)

> **Safe-by-Default:** `DemoMode` is **`false`** in `appsettings.json` and `docker-compose.yml`. Demo credentials are never created or shown on `/login` in Production.

| Role | Username | Password | Permissions |
| :--- | :--- | :--- | :--- |
| **Admin** | `admin` | `SentinelAdmin!2026` | Full access, target deletion, scanning, triage, audit verification |
| **Analyst** | `analyst` | `AnalystDemo!2026` | Add targets, trigger scans, triage findings, export reports |
| **Viewer** | `viewer` | `ViewerDemo!2026` | Read-only dashboard, reports, and audit verification |

### Option 2: Run with Docker Compose

```bash
# Production-safe default (DemoMode=false; supply your own initial admin passphrase)
SENTINELGATE_ADMIN_PASSWORD="YourStrongPassphrase!2026" docker compose up --build

# Or local portfolio evaluation with DemoMode explicitly opted in:
docker compose -f docker-compose.yml -f docker-compose.demo.yml up --build
# Open http://localhost:8080
```

> **Offline vs. Online Capabilities:** Local repository scans, Secret/Entropy analysis, Roslyn C# AST SAST, and the offline CVE fallback run 100% air-gapped. Live OSV.dev CVE enrichment (6s timeout with graceful offline fallback), public GitHub archive scanning (`https://github.com/.../archive/HEAD.zip`), and external HTTP header audits require outbound HTTPS. See [SECURITY.md](SECURITY.md) for reverse-proxy TLS and audit-chain threat boundaries.

### Option 3: Run the DevSecOps CLI (`sentinel-cli`)

```bash
# Run against the built-in intentionally vulnerable demo lab
dotnet run --project src/SentinelGate.Cli -- demo --sarif demo.sarif --html demo.html

# Scan any local repository with a CI/CD quality gate (exits 2 on High/Critical findings)
dotnet run --project src/SentinelGate.Cli -- scan --path . --fail-on High --sarif report.sarif

# Audit a live HTTP/HTTPS endpoint's security headers
dotnet run --project src/SentinelGate.Cli -- headers --url https://example.com
```

---

## Running Automated Tests

SentinelGate includes both **xUnit Unit Tests** (domain scoring, secret redaction & Shannon entropy, C# SAST, CVE parsing, HTTP header evaluation, PBKDF2 hashing, SHA-256 tamper detection, SARIF export) and **End-to-End Integration Tests** (`WebApplicationFactory<Program>` validating security headers, cookie auth, RBAC enforcement, and live audit verification):

```bash
dotnet test SentinelGate.slnx --verbosity normal
```

---

## REST API Overview

| Method | Endpoint | Access | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Public | Container/service health probe with hardened security headers |
| `GET` | `/api/v1/dashboard` | Authenticated | Aggregate posture score, active severity counts, totals |
| `GET` / `POST` | `/api/v1/projects` | Auth / Analyst+ | List or register monitored repositories & HTTP endpoints |
| `DELETE` | `/api/v1/projects/{id}` | Admin | Remove a monitored target |
| `GET` / `POST` | `/api/v1/scans` | Auth / Analyst+ | List scan history or enqueue an async background scan (`202 Accepted`) |
| `PATCH` | `/api/v1/findings/{id}/triage` | Analyst+ | Update finding triage status and recalculate posture score |
| `GET` | `/api/v1/scans/{id}/export/sarif` | Authenticated | Download GitHub Code Scanning–compatible SARIF 2.1.0 report |
| `GET` | `/api/v1/scans/{id}/export/html` | Authenticated | Download standalone executive HTML report |
| `GET` | `/api/v1/audit/verify` | Authenticated | Verify cryptographic SHA-256 integrity of the entire audit ledger |

---

## Solution Structure (6 Runtime Projects + 2 Test Projects)

```text
SentinelGate/
├── src/
│   ├── SentinelGate.Domain/          # Pure domain entities, enums, weighted SecurityScoreCalculator (0 deps)
│   ├── SentinelGate.Application/     # Orchestrator, TargetValidationGuard (SSRF/Path), SARIF/HTML exporters, contracts
│   ├── SentinelGate.Engines/         # Roslyn C# AST SAST (9 rules), Secret/Entropy, OSV.dev CVE, HTTP Header scanners
│   ├── SentinelGate.Infrastructure/  # EF Core SQLite + Migrations, PBKDF2, SHA-256 API Keys & Audit Chain, OSV & GitHub clients
│   ├── SentinelGate.Web/             # ASP.NET Core 10 Blazor Radar/Graph UI, Minimal REST API, SignalR Hub, DualAuth
│   └── SentinelGate.Cli/             # Standalone DevSecOps CLI tool with CI/CD exit-code policy gates & --upload
├── tests/
│   ├── SentinelGate.UnitTests/       # Clean Architecture boundary checks, Zip-Slip, SSRF, Roslyn AST, Secret, Audit tests
│   └── SentinelGate.IntegrationTests/# WebApplicationFactory: SSRF bypasses, Audit tamper, DualAuth, RBAC, Prod defaults
├── docs/
│   ├── ARCHITECTURE.md               # Dependency graph, sequence diagrams, offline/TLS notes
│   └── adr/                          # Architecture Decision Records (ADR-001 through ADR-004)
├── .github/workflows/ci.yml          # Strict warnings-as-errors build, full test suite, & CLI self-scan gate
├── Dockerfile                        # Hardened multi-stage non-root container
├── docker-compose.yml                # Safe-by-default production compose (DemoMode=false)
└── docker-compose.demo.yml           # Explicit local evaluation opt-in override
```

---

## Roadmap (Work in Progress)

- [x] 6-runtime-project Clean Architecture (`Domain`, `Application`, `Engines`, `Infrastructure`, `Web`, `Cli`) with CI-enforced boundary tests
- [x] Roslyn `CSharpSyntaxTree` SAST engine with 9 modular `IRoslynSecurityRule` analyzers
- [x] Secret leak detection (Shannon entropy + redaction), OSV.dev CVE scanning (with air-gap fallback), HTTP header auditing
- [x] DNS-resolved SSRF, path-traversal, and Zip-Slip guardrails + adversarial unit/integration tests
- [x] Dual Auth (HttpOnly Cookies + SHA-256 hashed scoped API keys), safe-by-default `DemoMode` opt-in, & CLI upload
- [x] EF Core SQLite migrations, Fingerprint triage carry-over, and SHA-256 hash-chained audit ledger
- [x] Animated Threat Surface Radar + interactive curved Bezier Attack Graph (`/topology`) + DEFCON HUD
- [x] Strict `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>` with patched transitive NuGet dependencies
- [ ] External KMS/Ed25519 audit-chain signing & WORM anchoring
- [ ] Scheduled recurring scans & webhook/alert notifications (Slack / Discord / email)
- [ ] Optional PostgreSQL storage provider & live dashboard screenshots

---

## License

Released under the [MIT License](LICENSE). Built by **Can-Luca Oelker**.
