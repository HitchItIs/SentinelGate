# Security Policy, Threat Model & Hardening Assumptions

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.x     | Yes       |

## Built-In Security Controls

SentinelGate is engineered following OWASP ASVS / Secure SDLC practices:

- **Password Storage:** PBKDF2-SHA512 with 210,000 iterations, per-user 128-bit cryptographic salts (`RandomNumberGenerator`), and constant-time comparison (`CryptographicOperations.FixedTimeEquals`).
- **Safe-by-Default Bootstrapping:** `SentinelGate:DemoMode` defaults to `false` in `appsettings.json` and `docker-compose.yml`. Demo accounts and login-page credential hints are **never** created or displayed unless `DemoMode=true` is explicitly opted into (e.g., via `appsettings.Development.json` or `docker-compose.demo.yml`). Production deployments should supply an initial admin password via `SentinelGate__BootstrapAdminPassword`.
- **Dual Authentication & RBAC:**
  - Interactive browser sessions use `HttpOnly`, `SameSite=Lax`, sliding-expiration cookies backed by persisted ASP.NET Core DataProtection keys (`SentinelGate:DataProtectionKeysPath`).
  - Headless `sentinel-cli` / CI uploads authenticate via `X-Api-Key` against **SHA-256 hash-only** scoped keys (`ApiKeyRecord`) with expiration, revocation, and anti-privilege-escalation checks (Analysts cannot mint Admin keys).
- **HTTP Response Hardening:** `SecurityHeadersMiddleware` emits `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `HSTS` (over HTTPS), and strips `Server` / `X-Powered-By`.
- **Scanner Self-Defense (SSRF, Path Traversal & Zip-Slip):**
  - `TargetValidationGuard` resolves hostnames via DNS and blocks loopback, RFC1918 private ranges, CGNAT, cloud metadata (`169.254.169.254`), and IPv4-mapped IPv6 bypasses (`::ffff:127.0.0.1`) when `AllowPrivateNetworkTargets=false` (Production default).
  - Local directory scans canonicalize paths (`Path.GetFullPath`), block OS system directories, and enforce `AllowedScanRoots` containment.
  - GitHub repository archive extraction enforces a 50 MB download cap and strict **Zip-Slip** path containment checks before writing any file.
- **Secret Redaction Before Persistence:** Detected secrets are masked (`AKIA****KEY9`) prior to database persistence and report export so the dashboard cannot act as a secondary credential leak.

---

## Known Threat Model Boundaries & Production Deployment Assumptions

### 1. Audit-Chain Reality Check (SHA-256 Chain vs. Full DB Compromise)
SentinelGate's `HashChainedAuditLogger` links every `AuditLogEntry` via `SHA-256(PreviousHash | Timestamp | Actor | Action | Resource | Details)`.
- **What this proves:** Accidental corruption, naive SQL edits, or partial row tampering break verification at the exact altered `Id`.
- **What this does NOT stop on its own:** An attacker who already holds **full write access to the SQLite database file** can recompute the entire SHA-256 chain from genesis.
- **Production mitigation:** For high-assurance compliance environments, combine hash chaining with **external asymmetric signing (HMAC/Ed25519 with a KMS-held key)** or **external WORM/append-only anchoring** (shipping periodic chain head hashes to an immutable S3 Object Lock bucket, remote syslog, or transparency log).

### 2. Reverse-Proxy TLS Termination & Cookie Security
SentinelGate runs HTTP internally on port `8080` in Docker and configures `ForwardedHeadersOptions` (`X-Forwarded-For`, `X-Forwarded-Proto`) with `CookieSecurePolicy.SameAsRequest`.
- **Deployment requirement:** In Production, place SentinelGate behind a TLS-terminating reverse proxy (Nginx, Caddy, Traefik, or cloud ALB) that strips untrusted client `X-Forwarded-*` headers and injects `X-Forwarded-Proto: https`. When behind a trusted proxy, restrict `KnownProxies` / `KnownNetworks` and terminate TLS 1.2/1.3 at the edge so `Secure` cookies and `Strict-Transport-Security` activate on every response.

### 3. External Network & Air-Gap Modes
- **Fully offline / air-gapped capable:** Local repository scans, Secret/Entropy scanning, Roslyn C# AST SAST, built-in Demo Lab, SARIF/HTML export, and deterministic offline CVE catalog fallback (`EnableOfflineFallback = true`).
- **Requires outbound HTTPS:** Live OSV.dev batch CVE enrichment (`https://api.osv.dev/v1/querybatch`, 6s timeout with graceful offline fallback), public GitHub archive downloads (`https://github.com/.../archive/HEAD.zip`, subject to GitHub rate limits), and live external HTTP header audits.

---

## Reporting a Vulnerability

If you discover a security issue in SentinelGate, please open a private GitHub Security Advisory or contact the maintainer directly with reproduction steps.
