# ADR-004: DNS-Resolved SSRF & Path-Traversal `TargetValidationPolicy`

- **Status:** Accepted
- **Date:** 2026-12-21

## Context
A security scanner that accepts user-supplied HTTP URLs and local directory paths introduces two classic high-severity risks if deployed on a shared host: **Server-Side Request Forgery (SSRF)** against internal services or cloud metadata (`169.254.169.254`), and **Path Traversal** reading sensitive host directories (`C:\Windows`, `/etc`).

## Decision
We implemented `TargetValidationGuard` (`ITargetValidationGuard`), enforced at both API/UI target creation and inside `ScanOrchestrator` prior to execution:
- Resolves target hostnames via `IDnsResolver` and rejects loopback (`127.0.0.0/8`, `::1`), RFC1918 private networks, link-local / cloud metadata (`169.254.0.0/16`), CGNAT, and IPv4-mapped IPv6 bypasses (`::ffff:169.254.169.254`) when `AllowPrivateNetworkTargets = false` (Production default).
- Canonicalizes local directory paths with `Path.GetFullPath()`, blocks OS system roots, and enforces `AllowedScanRoots` containment in Production.
- Provides clean dev overrides via `appsettings.Development.json` so local demos remain frictionless.

## Consequences
- **Positive:** Defense-in-depth protection at both ingress and scan execution time, fully unit-tested with a mock `IDnsResolver`.
- **Trade-off:** DNS resolution happens prior to `HttpClient` connection; ultra-high-security deployments should additionally pair this with egress firewall rules to neutralize race-condition DNS rebinding.
