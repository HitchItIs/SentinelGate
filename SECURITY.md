# Security Policy & Design Notes

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.x     | Yes       |

## Built-In Security Controls

SentinelGate is engineered following OWASP ASVS / Secure SDLC practices:

- **Password Storage:** PBKDF2-SHA512 with 210,000 iterations, per-user 128-bit cryptographic salts (`RandomNumberGenerator`), and constant-time comparison (`CryptographicOperations.FixedTimeEquals`).
- **Session Cookies:** `HttpOnly`, `SameSite=Lax`, sliding expiration, and `SecurePolicy=SameAsRequest`.
- **Role-Based Access Control (RBAC):** Strict policy enforcement across `Admin`, `Analyst`, and `Viewer` roles on both Blazor UI and Minimal REST APIs.
- **HTTP Response Hardening:** Custom `SecurityHeadersMiddleware` emits `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `HSTS` (over HTTPS), and strips `Server` / `X-Powered-By`.
- **Secret Redaction:** Detected secrets are automatically masked (`AKIA****KEY9`) before persistence so the dashboard never acts as a secondary secret leak.
- **Tamper-Evident Audit Log:** Every authentication, scan, triage, and export event is SHA-256 hash-chained (`EntryHash = SHA256(PrevHash | Timestamp | Actor | Action | Resource | Details)`), enabling instant cryptographic integrity verification.

## Reporting a Vulnerability

If you discover a security issue in SentinelGate, please open a private security advisory on GitHub or contact the maintainer directly with reproduction steps.
