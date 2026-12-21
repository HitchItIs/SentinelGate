# ADR-003: Dual Auth (HttpOnly Cookies + SHA-256 Scoped API Keys) & Hash-Chained Audit Log

- **Status:** Accepted
- **Date:** 2026-12-21

## Context
SentinelGate serves two distinct callers: interactive security analysts using the Blazor web dashboard, and headless `sentinel-cli` / GitHub Actions pipelines uploading scan results (`POST /api/v1/scans/ingest`). Additionally, security compliance teams require proof that audit logs have not been altered retroactively.

## Decision
1. **Dual Auth (`PolicyScheme`):** Requests with `X-Api-Key` authenticate against `ApiKeyAuthenticationHandler`; all other requests use `HttpOnly`, `SameSite=Lax` ASP.NET Core cookies backed by PBKDF2-SHA512 (210,000 iterations).
2. **Hash-Only API Keys:** Generated keys (`sg_live_<32-byte-base64url>`) are shown once on creation and persisted solely as a SHA-256 hash + 16-character prefix, with expiration and revocation support.
3. **SHA-256 Hash-Chained Audit Trail:** Each `AuditLogEntry` hashes the previous entry's `EntryHash` together with its canonical payload under a `SemaphoreSlim` lock, verifiable on demand via `/api/v1/audit/verify`.

## Consequences
- **Positive:** Database disclosure does not reveal plaintext passwords or usable API keys; accidental corruption or partial SQLite edits break chain verification at the exact altered row ID.
- **Trade-off & Threat Model Limit:** Lost API keys cannot be recovered and must be re-issued; hash chaining serializes audit writes (acceptable for AppSec event rates). Importantly, a local SHA-256 chain does **not** defend against an attacker with full write access to the SQLite file who recomputes the entire chain from genesis — high-assurance production deployments should anchor chain head hashes to external WORM storage or sign entries with a KMS-backed key.
