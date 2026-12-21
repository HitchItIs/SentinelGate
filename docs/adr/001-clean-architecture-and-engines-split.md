# ADR-001: Clean Architecture with Dedicated `SentinelGate.Engines` Library

- **Status:** Accepted
- **Date:** 2026-12-21

## Context
SentinelGate needs to share four security scanning engines (Secret Detection, Roslyn C# SAST, OSV.dev CVE Scanning, and HTTP Header Auditing) between both the ASP.NET Core Blazor server (`SentinelGate.Web`) and the standalone DevSecOps CLI (`sentinel-cli`), without coupling core business logic to Roslyn compiler assemblies or EF Core.

## Decision
We adopted a **6-runtime-project (+ 2 test projects = 8 total in `SentinelGate.slnx`)** Clean Architecture layout (`Domain`, `Application`, `Engines`, `Infrastructure`, `Web`, `Cli`) enforced by automated `ArchitectureBoundaryTests`:
- `Domain` has zero external dependencies.
- `Application` defines thin interfaces and orchestration (`ISecurityScanner`, `IUserAuthenticationService`, `ScanOrchestrator`).
- `Engines` isolates `Microsoft.CodeAnalysis.CSharp` and scanner implementations as plug-ins registered via DI.
- `Web` and `Cli` act strictly as composition roots — `Web` endpoints and Blazor components never access `SentinelGateDbContext` directly.

## Consequences
- **Positive:** Both `Web` and `Cli` reuse the exact same scanning engines; `Domain` and `Application` stay fast to compile and trivial to unit test; adding a 5th scanner (e.g., Dockerfile or Terraform) requires only implementing `ISecurityScanner`.
- **Trade-off:** Slightly more `.csproj` files than a single-project monolith, offset by crystal-clear module boundaries.
