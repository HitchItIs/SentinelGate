using System.Net;
using System.Text;
using SentinelGate.Domain.Entities;
using SentinelGate.Domain.Enums;

namespace SentinelGate.Application.Services;

/// <summary>
/// Generates a self-contained executive HTML security report suitable for stakeholder handoff.
/// </summary>
public static class HtmlReportExporter
{
    public static string Export(SecurityScan scan, string projectName)
    {
        var sb = new StringBuilder();
        var encodedProject = WebUtility.HtmlEncode(projectName);

        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"en\"><head><meta charset=\"utf-8\" />");
        sb.AppendLine($"<title>SentinelGate Security Report — {encodedProject}</title>");
        sb.AppendLine("<style>");
        sb.AppendLine("body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0b1120;color:#e2e8f0;margin:0;padding:32px;line-height:1.5}");
        sb.AppendLine(".wrap{max-width:1040px;margin:0 auto}");
        sb.AppendLine(".card{background:#111827;border:1px solid #1f2937;border-radius:12px;padding:24px;margin-bottom:20px}");
        sb.AppendLine(".header{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:16px}");
        sb.AppendLine(".grade{font-size:44px;font-weight:800;color:#10b981;background:#064e3b33;border:2px solid #10b981;border-radius:12px;padding:8px 22px}");
        sb.AppendLine(".badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:700;text-transform:uppercase}");
        sb.AppendLine(".Critical{background:#7f1d1d;color:#fecaca}.High{background:#7c2d12;color:#fed7aa}.Medium{background:#78350f;color:#fde68a}.Low{background:#1e3a8a;color:#bfdbfe}.Info{background:#334155;color:#cbd5e1}");
        sb.AppendLine("code,pre{background:#020617;border:1px solid #1e293b;border-radius:8px;padding:10px;display:block;overflow-x:auto;color:#38bdf8;font-size:13px}");
        sb.AppendLine(".meta{color:#94a3b8;font-size:13px}");
        sb.AppendLine("</style></head><body><div class=\"wrap\">");

        sb.AppendLine("<div class=\"card header\"><div>");
        sb.AppendLine($"<h1 style=\"margin:0 0 6px 0\">SentinelGate Security Posture Report</h1>");
        sb.AppendLine($"<div class=\"meta\">Project: <strong>{encodedProject}</strong> &bull; Scan ID: {scan.Id} &bull; Completed: {scan.CompletedAtUtc:yyyy-MM-dd HH:mm:ss} UTC</div>");
        sb.AppendLine($"<div class=\"meta\">Files scanned: {scan.FilesScanned} &bull; Rules evaluated: {scan.RulesEvaluated} &bull; Total findings: {scan.Findings.Count}</div>");
        sb.AppendLine("</div>");
        sb.AppendLine($"<div class=\"grade\">{WebUtility.HtmlEncode(scan.SecurityGrade)} <span style=\"font-size:18px\">({scan.SecurityScore}/100)</span></div>");
        sb.AppendLine("</div>");

        if (scan.Findings.Count == 0)
        {
            sb.AppendLine("<div class=\"card\"><h2>No Security Findings Detected</h2><p>All evaluated checks passed with zero active risks.</p></div>");
        }
        else
        {
            foreach (var f in scan.Findings.OrderByDescending(x => x.Severity))
            {
                sb.AppendLine("<div class=\"card\">");
                sb.AppendLine($"<div style=\"display:flex;justify-content:space-between;align-items:center;gap:12px\">");
                sb.AppendLine($"<h3 style=\"margin:0\">{WebUtility.HtmlEncode(f.Title)}</h3>");
                sb.AppendLine($"<span class=\"badge {f.Severity}\">{f.Severity}</span></div>");
                sb.AppendLine($"<p class=\"meta\">{WebUtility.HtmlEncode(f.RuleId)} &bull; {f.Category} &bull; {WebUtility.HtmlEncode(f.Location)}{(f.LineNumber.HasValue ? $":{f.LineNumber}" : "")} &bull; {WebUtility.HtmlEncode(f.CweId ?? "")} &bull; Status: {f.Status}</p>");
                sb.AppendLine($"<p>{WebUtility.HtmlEncode(f.Description)}</p>");
                if (!string.IsNullOrWhiteSpace(f.RedactedSnippet))
                {
                    sb.AppendLine($"<pre>{WebUtility.HtmlEncode(f.RedactedSnippet)}</pre>");
                }
                sb.AppendLine($"<p><strong>Remediation:</strong> {WebUtility.HtmlEncode(f.Remediation)}</p>");
                sb.AppendLine("</div>");
            }
        }

        sb.AppendLine("</div></body></html>");
        return sb.ToString();
    }
}
