using SentinelGate.Application.DTOs;
using SentinelGate.Application.Interfaces;
using SentinelGate.Domain.Enums;

namespace SentinelGate.Engines.Scanners;

/// <summary>
/// Audits live HTTP/HTTPS endpoints against OWASP Secure Headers best practices,
/// TLS enforcement, cookie hardening, and server version fingerprinting.
/// </summary>
public sealed class HttpSecurityHeaderScanner(HttpClient httpClient) : ISecurityScanner
{
    public string Name => "HTTP Security Headers & TLS Posture Auditor";

    public bool Supports(TargetType targetType) => targetType == TargetType.HttpEndpoint;

    public async Task<ScannerExecutionResult> ScanAsync(
        ScanRequestContext context,
        CancellationToken cancellationToken = default)
    {
        if (!Uri.TryCreate(context.TargetLocation, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            throw new InvalidOperationException($"Invalid HTTP/HTTPS target URL: '{context.TargetLocation}'.");
        }

        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        request.Headers.UserAgent.ParseAdd("SentinelGate-SecurityAuditor/1.0");

        using var response = await httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        var findings = EvaluateResponseHeaders(uri, response);

        return new ScannerExecutionResult(Name, 1, 9, findings);
    }

    public static IReadOnlyList<DetectedFinding> EvaluateResponseHeaders(Uri targetUri, HttpResponseMessage response)
    {
        var findings = new List<DetectedFinding>();
        var target = targetUri.ToString();

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var h in response.Headers)
        {
            headers[h.Key] = string.Join(", ", h.Value);
        }

        foreach (var h in response.Content.Headers)
        {
            headers[h.Key] = string.Join(", ", h.Value);
        }

        // 1. HTTPS Transport Check
        if (!targetUri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(new DetectedFinding(
                RuleId: "SG-HDR-001",
                Title: "Unencrypted HTTP Endpoint (No TLS)",
                Description: "The scanned endpoint was accessed over plain HTTP, exposing traffic and credentials to eavesdropping.",
                Severity: FindingSeverity.High,
                Category: ScanCategory.HttpSecurityHeaders,
                Location: target,
                LineNumber: null,
                RedactedSnippet: $"Scheme: {targetUri.Scheme} (Status: {(int)response.StatusCode})",
                Remediation: "Enable HTTPS with TLS 1.2/1.3 and enforce app.UseHttpsRedirection() and app.UseHsts() in ASP.NET Core.",
                CweId: "CWE-319",
                OwaspCategory: "A02:2021 Cryptographic Failures"));
        }

        // 2. Strict-Transport-Security (HSTS)
        if (!headers.TryGetValue("Strict-Transport-Security", out var hsts))
        {
            findings.Add(new DetectedFinding(
                RuleId: "SG-HDR-002",
                Title: "Missing Strict-Transport-Security (HSTS) Header",
                Description: "HSTS instructs browsers to only connect via HTTPS, defending against SSL stripping attacks.",
                Severity: targetUri.Scheme == Uri.UriSchemeHttps ? FindingSeverity.High : FindingSeverity.Medium,
                Category: ScanCategory.HttpSecurityHeaders,
                Location: target,
                LineNumber: null,
                RedactedSnippet: "Strict-Transport-Security: <missing>",
                Remediation: "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains",
                CweId: "CWE-523",
                OwaspCategory: "A05:2021 Security Misconfiguration"));
        }
        else if (!hsts.Contains("max-age=", StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(new DetectedFinding(
                RuleId: "SG-HDR-002B",
                Title: "Weak HSTS Header Configuration",
                Description: "HSTS header is present but does not define a valid max-age directive.",
                Severity: FindingSeverity.Low,
                Category: ScanCategory.HttpSecurityHeaders,
                Location: target,
                LineNumber: null,
                RedactedSnippet: $"Strict-Transport-Security: {hsts}",
                Remediation: "Configure max-age to at least 31536000 seconds (1 year) with includeSubDomains.",
                CweId: "CWE-523",
                OwaspCategory: "A05:2021 Security Misconfiguration"));
        }

        // 3. Content-Security-Policy (CSP)
        if (!headers.TryGetValue("Content-Security-Policy", out var csp))
        {
            findings.Add(new DetectedFinding(
                RuleId: "SG-HDR-003",
                Title: "Missing Content-Security-Policy (CSP) Header",
                Description: "Without a CSP, the browser cannot restrict script/resource origins, increasing Cross-Site Scripting (XSS) impact.",
                Severity: FindingSeverity.High,
                Category: ScanCategory.HttpSecurityHeaders,
                Location: target,
                LineNumber: null,
                RedactedSnippet: "Content-Security-Policy: <missing>",
                Remediation: "Define a strict policy, e.g.: Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'",
                CweId: "CWE-693",
                OwaspCategory: "A05:2021 Security Misconfiguration"));
        }
        else if (csp.Contains("'unsafe-eval'", StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(new DetectedFinding(
                RuleId: "SG-HDR-003B",
                Title: "Permissive CSP Directive ('unsafe-eval')",
                Description: "Allowing 'unsafe-eval' weakens XSS mitigation by permitting dynamic code evaluation.",
                Severity: FindingSeverity.Medium,
                Category: ScanCategory.HttpSecurityHeaders,
                Location: target,
                LineNumber: null,
                RedactedSnippet: $"Content-Security-Policy: {Truncate(csp)}",
                Remediation: "Remove 'unsafe-eval' from script-src and refactor dynamic JavaScript evaluation.",
                CweId: "CWE-693",
                OwaspCategory: "A05:2021 Security Misconfiguration"));
        }

        // 4. X-Content-Type-Options
        if (!headers.TryGetValue("X-Content-Type-Options", out var xcto) ||
            !xcto.Contains("nosniff", StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(new DetectedFinding(
                RuleId: "SG-HDR-004",
                Title: "Missing X-Content-Type-Options: nosniff",
                Description: "Browsers may MIME-sniff responses away from the declared Content-Type, enabling script execution attacks.",
                Severity: FindingSeverity.Medium,
                Category: ScanCategory.HttpSecurityHeaders,
                Location: target,
                LineNumber: null,
                RedactedSnippet: $"X-Content-Type-Options: {xcto ?? "<missing>"}",
                Remediation: "Add header: X-Content-Type-Options: nosniff",
                CweId: "CWE-16",
                OwaspCategory: "A05:2021 Security Misconfiguration"));
        }

        // 5. Clickjacking protection (X-Frame-Options or CSP frame-ancestors)
        var hasFrameAncestors = csp?.Contains("frame-ancestors", StringComparison.OrdinalIgnoreCase) == true;
        if (!headers.ContainsKey("X-Frame-Options") && !hasFrameAncestors)
        {
            findings.Add(new DetectedFinding(
                RuleId: "SG-HDR-005",
                Title: "Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
                Description: "The page can be embedded in cross-origin iframes, exposing users to UI redressing / clickjacking attacks.",
                Severity: FindingSeverity.Medium,
                Category: ScanCategory.HttpSecurityHeaders,
                Location: target,
                LineNumber: null,
                RedactedSnippet: "X-Frame-Options: <missing>",
                Remediation: "Add header: X-Frame-Options: DENY (or CSP directive frame-ancestors 'none').",
                CweId: "CWE-1021",
                OwaspCategory: "A05:2021 Security Misconfiguration"));
        }

        // 6. Referrer-Policy
        if (!headers.ContainsKey("Referrer-Policy"))
        {
            findings.Add(new DetectedFinding(
                RuleId: "SG-HDR-006",
                Title: "Missing Referrer-Policy Header",
                Description: "Sensitive URL paths or tokens may leak in Referer headers when navigating to third-party origins.",
                Severity: FindingSeverity.Low,
                Category: ScanCategory.HttpSecurityHeaders,
                Location: target,
                LineNumber: null,
                RedactedSnippet: "Referrer-Policy: <missing>",
                Remediation: "Add header: Referrer-Policy: strict-origin-when-cross-origin",
                CweId: "CWE-200",
                OwaspCategory: "A05:2021 Security Misconfiguration"));
        }

        // 7. Permissions-Policy
        if (!headers.ContainsKey("Permissions-Policy"))
        {
            findings.Add(new DetectedFinding(
                RuleId: "SG-HDR-007",
                Title: "Missing Permissions-Policy Header",
                Description: "Browser features such as camera, microphone, and geolocation are not explicitly restricted.",
                Severity: FindingSeverity.Low,
                Category: ScanCategory.HttpSecurityHeaders,
                Location: target,
                LineNumber: null,
                RedactedSnippet: "Permissions-Policy: <missing>",
                Remediation: "Add header: Permissions-Policy: camera=(), microphone=(), geolocation=()",
                CweId: "CWE-693",
                OwaspCategory: "A05:2021 Security Misconfiguration"));
        }

        // 8. Server / Technology Fingerprinting
        if (headers.TryGetValue("X-Powered-By", out var poweredBy) && !string.IsNullOrWhiteSpace(poweredBy))
        {
            findings.Add(new DetectedFinding(
                RuleId: "SG-HDR-008",
                Title: "Server Technology Disclosed via X-Powered-By",
                Description: "Exposing backend framework versions assists attackers in targeting version-specific CVEs.",
                Severity: FindingSeverity.Low,
                Category: ScanCategory.HttpSecurityHeaders,
                Location: target,
                LineNumber: null,
                RedactedSnippet: $"X-Powered-By: {poweredBy}",
                Remediation: "Remove the X-Powered-By header in middleware or reverse proxy configuration.",
                CweId: "CWE-200",
                OwaspCategory: "A05:2021 Security Misconfiguration"));
        }

        // 9. Insecure Cookie Flags
        if (response.Headers.TryGetValues("Set-Cookie", out var cookies))
        {
            foreach (var cookie in cookies)
            {
                if (!cookie.Contains("HttpOnly", StringComparison.OrdinalIgnoreCase) ||
                    !cookie.Contains("SameSite", StringComparison.OrdinalIgnoreCase))
                {
                    var cookieName = cookie.Split('=').FirstOrDefault() ?? "cookie";
                    findings.Add(new DetectedFinding(
                        RuleId: "SG-HDR-009",
                        Title: $"Cookie '{cookieName}' Missing Hardening Attributes",
                        Description: "Session or application cookies should enforce HttpOnly, Secure, and SameSite attributes.",
                        Severity: FindingSeverity.Medium,
                        Category: ScanCategory.HttpSecurityHeaders,
                        Location: target,
                        LineNumber: null,
                        RedactedSnippet: $"Set-Cookie: {cookieName}=<redacted>",
                        Remediation: "Configure CookieOptions with HttpOnly = true, Secure = CookieSecurePolicy.Always, SameSite = SameSiteMode.Lax or Strict.",
                        CweId: "CWE-614",
                        OwaspCategory: "A05:2021 Security Misconfiguration"));
                }
            }
        }

        return findings;
    }

    private static string Truncate(string value) =>
        value.Length > 140 ? value[..140] + "..." : value;
}
