using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.EntityFrameworkCore;
using SentinelGate.Application.Interfaces;
using SentinelGate.Application.Security;
using SentinelGate.Application.Services;
using SentinelGate.Domain.Entities;
using SentinelGate.Domain.Enums;
using SentinelGate.Infrastructure.Data;

namespace SentinelGate.Web.Endpoints;

public static class SentinelApiEndpoints
{
    public sealed record CreateProjectRequest(string Name, string Description, TargetType TargetType, string TargetLocation);
    public sealed record TriggerScanRequest(Guid ProjectTargetId);
    public sealed record TriageFindingRequest(FindingStatus Status, string? Note);
    public sealed record CreateApiKeyRequest(string Name, UserRole Role, int? ExpiresInDays = 90);
    public sealed record IngestFindingPayload(
        string RuleId,
        string Title,
        string Description,
        FindingSeverity Severity,
        ScanCategory Category,
        string Location,
        int? LineNumber,
        string? RedactedSnippet,
        string Remediation,
        string Fingerprint,
        string? CweId,
        string? OwaspCategory,
        string? CveId);
    public sealed record IngestScanRequest(
        string ProjectName,
        TargetType TargetType,
        string TargetLocation,
        int FilesScanned,
        int RulesEvaluated,
        List<IngestFindingPayload> Findings);

    public static WebApplication MapSentinelGateApi(this WebApplication app)
    {
        app.MapGet("/health", () => Results.Ok(new
        {
            status = "Healthy",
            service = "SentinelGate",
            timestampUtc = DateTimeOffset.UtcNow
        })).AllowAnonymous();

        // Cookie Auth Form Endpoints (standard HTTP POST so browsers & Blazor set HttpOnly cookies cleanly)
        app.MapPost("/auth/login", async (
            HttpContext httpContext,
            SentinelGateDbContext db,
            IPasswordHasher hasher,
            IAuditLogger auditLogger) =>
        {
            var form = await httpContext.Request.ReadFormAsync();
            var username = form["username"].ToString().Trim();
            var password = form["password"].ToString();
            var returnUrl = form["returnUrl"].ToString();

            var user = await db.Users.FirstOrDefaultAsync(u =>
                u.Username.ToLower() == username.ToLower() && u.IsActive);

            if (user is null || !hasher.VerifyPassword(password, user.PasswordHash, user.PasswordSalt))
            {
                await auditLogger.LogAsync(
                    actor: string.IsNullOrWhiteSpace(username) ? "anonymous" : username,
                    action: "LOGIN_FAILED",
                    resource: "Auth/Login",
                    details: "Invalid username or password attempt.");

                return Results.Redirect("/login?error=invalid");
            }

            user.LastLoginAtUtc = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync();

            var claims = new List<Claim>
            {
                new(ClaimTypes.NameIdentifier, user.Id.ToString()),
                new(ClaimTypes.Name, user.Username),
                new(ClaimTypes.GivenName, user.DisplayName),
                new(ClaimTypes.Email, user.Email),
                new(ClaimTypes.Role, user.Role.ToString())
            };

            var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
            var principal = new ClaimsPrincipal(identity);

            await httpContext.SignInAsync(
                CookieAuthenticationDefaults.AuthenticationScheme,
                principal,
                new AuthenticationProperties
                {
                    IsPersistent = true,
                    ExpiresUtc = DateTimeOffset.UtcNow.AddHours(8)
                });

            await auditLogger.LogAsync(
                actor: user.Username,
                action: "LOGIN_SUCCESS",
                resource: "Auth/Login",
                details: $"Authenticated as role '{user.Role}'.");

            var safeRedirect = !string.IsNullOrWhiteSpace(returnUrl) &&
                               returnUrl.StartsWith('/') &&
                               !returnUrl.StartsWith("//")
                ? returnUrl
                : "/";

            return Results.LocalRedirect(safeRedirect);
        }).AllowAnonymous();

        app.MapPost("/auth/logout", async (HttpContext httpContext, IAuditLogger auditLogger) =>
        {
            var actor = httpContext.User.Identity?.Name ?? "unknown";
            await httpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            await auditLogger.LogAsync(actor, "LOGOUT", "Auth/Logout", "User signed out.");
            return Results.Redirect("/login");
        });

        var api = app.MapGroup("/api/v1").RequireAuthorization();

        api.MapGet("/dashboard", async (IScanRepository repo, CancellationToken ct) =>
            Results.Ok(await repo.GetDashboardSummaryAsync(ct)));

        api.MapGet("/projects", async (IScanRepository repo, CancellationToken ct) =>
            Results.Ok(await repo.GetProjectsAsync(ct)));

        api.MapPost("/projects", async (
            CreateProjectRequest request,
            ClaimsPrincipal user,
            IScanRepository repo,
            ITargetValidationGuard targetGuard,
            IAuditLogger auditLogger,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(request.Name) || string.IsNullOrWhiteSpace(request.TargetLocation))
            {
                return Results.BadRequest(new { error = "Project name and target location are required." });
            }

            var validation = await targetGuard.ValidateAsync(request.TargetType, request.TargetLocation, ct);
            if (!validation.IsAllowed)
            {
                await auditLogger.LogAsync(
                    user.Identity?.Name ?? "api-user",
                    "TARGET_BLOCKED",
                    "Projects/Create",
                    $"Blocked unsafe target '{request.TargetLocation}': {validation.Reason}",
                    ct);
                return Results.BadRequest(new { error = validation.Reason });
            }

            var project = await repo.AddProjectAsync(new ProjectTarget
            {
                Name = request.Name.Trim(),
                Description = request.Description?.Trim() ?? string.Empty,
                TargetType = request.TargetType,
                TargetLocation = request.TargetLocation.Trim()
            }, ct);

            await auditLogger.LogAsync(
                user.Identity?.Name ?? "api-user",
                "PROJECT_CREATED",
                $"Project/{project.Id}",
                $"Registered target '{project.Name}' ({project.TargetType}).",
                ct);

            return Results.Created($"/api/v1/projects/{project.Id}", project);
        }).RequireAuthorization("AnalystOrAdmin");

        api.MapDelete("/projects/{id:guid}", async (
            Guid id,
            ClaimsPrincipal user,
            IScanRepository repo,
            IAuditLogger auditLogger,
            CancellationToken ct) =>
        {
            await repo.DeleteProjectAsync(id, ct);
            await auditLogger.LogAsync(
                user.Identity?.Name ?? "api-user",
                "PROJECT_DELETED",
                $"Project/{id}",
                "Removed monitored project target.",
                ct);
            return Results.NoContent();
        }).RequireAuthorization("AdminOnly");

        api.MapGet("/scans", async (IScanRepository repo, CancellationToken ct) =>
        {
            var scans = await repo.GetRecentScansAsync(30, ct);
            return Results.Ok(scans.Select(s => new
            {
                s.Id,
                s.ProjectTargetId,
                ProjectName = s.ProjectTarget?.Name ?? "Unknown",
                s.Status,
                s.TriggeredBy,
                s.QueuedAtUtc,
                s.CompletedAtUtc,
                s.FilesScanned,
                s.RulesEvaluated,
                s.SecurityScore,
                s.SecurityGrade,
                FindingsCount = s.Findings.Count
            }));
        });

        api.MapGet("/scans/{id:guid}", async (Guid id, IScanRepository repo, CancellationToken ct) =>
        {
            var scan = await repo.GetScanWithFindingsAsync(id, ct);
            return scan is null ? Results.NotFound() : Results.Ok(scan);
        });

        api.MapPost("/scans", async (
            TriggerScanRequest request,
            ClaimsPrincipal user,
            IScanRepository repo,
            IScanJobQueue queue,
            IAuditLogger auditLogger,
            CancellationToken ct) =>
        {
            var project = await repo.GetProjectByIdAsync(request.ProjectTargetId, ct);
            if (project is null)
            {
                return Results.NotFound(new { error = "Project target not found." });
            }

            var actor = user.Identity?.Name ?? "api-user";
            var scan = await repo.CreateScanAsync(new SecurityScan
            {
                ProjectTargetId = project.Id,
                TriggeredBy = actor,
                Status = ScanStatus.Queued
            }, ct);

            await queue.EnqueueAsync(scan.Id, ct);
            await auditLogger.LogAsync(actor, "SCAN_QUEUED", $"Scan/{scan.Id}", $"Queued security scan for '{project.Name}'.", ct);

            return Results.Accepted($"/api/v1/scans/{scan.Id}", new { scan.Id, scan.Status, project.Name });
        }).RequireAuthorization("AnalystOrAdmin");

        api.MapPatch("/findings/{id:guid}/triage", async (
            Guid id,
            TriageFindingRequest request,
            ClaimsPrincipal user,
            IScanRepository repo,
            IAuditLogger auditLogger,
            CancellationToken ct) =>
        {
            var actor = user.Identity?.Name ?? "api-user";
            var updated = await repo.UpdateFindingTriageAsync(id, request.Status, request.Note, actor, ct);
            if (updated is null)
            {
                return Results.NotFound();
            }

            await auditLogger.LogAsync(
                actor,
                "FINDING_TRIAGED",
                $"Finding/{id}",
                $"Marked '{updated.RuleId}' as {request.Status}. Note: {request.Note ?? "-"}",
                ct);

            return Results.Ok(new
            {
                updated.Id,
                updated.Status,
                updated.TriageNote,
                updated.TriagedBy,
                updated.TriagedAtUtc
            });
        }).RequireAuthorization("AnalystOrAdmin");

        api.MapGet("/scans/{id:guid}/export/sarif", async (
            Guid id,
            ClaimsPrincipal user,
            IScanRepository repo,
            IAuditLogger auditLogger,
            CancellationToken ct) =>
        {
            var scan = await repo.GetScanWithFindingsAsync(id, ct);
            if (scan is null)
            {
                return Results.NotFound();
            }

            var projectName = scan.ProjectTarget?.Name ?? "SentinelGate-Target";
            var sarifJson = SarifReportExporter.Export(scan, projectName);
            await auditLogger.LogAsync(user.Identity?.Name ?? "api-user", "REPORT_EXPORTED", $"Scan/{id}", "Exported SARIF 2.1.0 security report.", ct);

            return Results.File(
                Encoding.UTF8.GetBytes(sarifJson),
                "application/sarif+json",
                $"sentinelgate-{id:N}.sarif");
        });

        api.MapGet("/scans/{id:guid}/export/html", async (
            Guid id,
            ClaimsPrincipal user,
            IScanRepository repo,
            IAuditLogger auditLogger,
            CancellationToken ct) =>
        {
            var scan = await repo.GetScanWithFindingsAsync(id, ct);
            if (scan is null)
            {
                return Results.NotFound();
            }

            var projectName = scan.ProjectTarget?.Name ?? "SentinelGate-Target";
            var html = HtmlReportExporter.Export(scan, projectName);
            await auditLogger.LogAsync(user.Identity?.Name ?? "api-user", "REPORT_EXPORTED", $"Scan/{id}", "Exported HTML executive report.", ct);

            return Results.File(
                Encoding.UTF8.GetBytes(html),
                "text/html; charset=utf-8",
                $"sentinelgate-report-{id:N}.html");
        });

        api.MapGet("/audit", async (IAuditLogger auditLogger, CancellationToken ct) =>
            Results.Ok(await auditLogger.GetRecentAsync(100, ct)));

        api.MapGet("/audit/verify", async (IAuditLogger auditLogger, CancellationToken ct) =>
            Results.Ok(await auditLogger.VerifyChainIntegrityAsync(ct)));

        // Scoped API Key Management (SHA-256 hash-only storage)
        api.MapGet("/api-keys", async (IApiKeyService keyService, CancellationToken ct) =>
        {
            var keys = await keyService.ListKeysAsync(ct);
            return Results.Ok(keys.Select(k => new
            {
                k.Id,
                k.Name,
                k.KeyPrefix,
                k.Role,
                k.CreatedBy,
                k.CreatedAtUtc,
                k.ExpiresAtUtc,
                k.RevokedAtUtc,
                k.LastUsedAtUtc,
                k.IsActive
            }));
        }).RequireAuthorization("AnalystOrAdmin");

        api.MapPost("/api-keys", async (
            CreateApiKeyRequest request,
            ClaimsPrincipal user,
            IApiKeyService keyService,
            IAuditLogger auditLogger,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(request.Name))
            {
                return Results.BadRequest(new { error = "API key name is required." });
            }

            // Prevent privilege escalation: non-Admin users cannot mint Admin keys
            if (request.Role == UserRole.Admin && !user.IsInRole("Admin"))
            {
                return Results.Forbid();
            }

            var actor = user.Identity?.Name ?? "api-user";
            var created = await keyService.CreateKeyAsync(request.Name, request.Role, actor, request.ExpiresInDays, ct);

            await auditLogger.LogAsync(
                actor,
                "API_KEY_CREATED",
                $"ApiKey/{created.Record.Id}",
                $"Issued scoped {created.Record.Role} key '{created.Record.Name}' ({created.Record.KeyPrefix}...).",
                ct);

            return Results.Created($"/api/v1/api-keys/{created.Record.Id}", new
            {
                created.Record.Id,
                created.Record.Name,
                created.Record.KeyPrefix,
                created.Record.Role,
                created.Record.ExpiresAtUtc,
                PlaintextKey = created.PlaintextKey
            });
        }).RequireAuthorization("AnalystOrAdmin");

        api.MapDelete("/api-keys/{id:guid}", async (
            Guid id,
            ClaimsPrincipal user,
            IApiKeyService keyService,
            IAuditLogger auditLogger,
            CancellationToken ct) =>
        {
            var revoked = await keyService.RevokeKeyAsync(id, ct);
            if (!revoked)
            {
                return Results.NotFound();
            }

            await auditLogger.LogAsync(
                user.Identity?.Name ?? "api-user",
                "API_KEY_REVOKED",
                $"ApiKey/{id}",
                "Revoked API key.",
                ct);

            return Results.NoContent();
        }).RequireAuthorization("AnalystOrAdmin");

        // CLI-to-Server Scan Ingestion Endpoint (supports X-Api-Key or Cookie Auth)
        api.MapPost("/scans/ingest", async (
            IngestScanRequest request,
            ClaimsPrincipal user,
            IScanRepository repo,
            IScanNotificationService notifier,
            IAuditLogger auditLogger,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(request.ProjectName))
            {
                return Results.BadRequest(new { error = "ProjectName is required." });
            }

            var actor = user.Identity?.Name ?? "sentinel-cli";
            var project = await repo.FindOrCreateProjectAsync(
                request.ProjectName,
                request.TargetType,
                string.IsNullOrWhiteSpace(request.TargetLocation) ? "cli://uploaded" : request.TargetLocation,
                ct);

            var now = DateTimeOffset.UtcNow;
            var scan = new SecurityScan
            {
                ProjectTargetId = project.Id,
                TriggeredBy = actor,
                Status = ScanStatus.Completed,
                QueuedAtUtc = now,
                StartedAtUtc = now,
                CompletedAtUtc = now,
                FilesScanned = request.FilesScanned,
                RulesEvaluated = request.RulesEvaluated
            };

            foreach (var item in request.Findings)
            {
                scan.Findings.Add(new SecurityFinding
                {
                    SecurityScanId = scan.Id,
                    RuleId = item.RuleId,
                    Title = item.Title,
                    Description = item.Description,
                    Severity = item.Severity,
                    Category = item.Category,
                    Status = FindingStatus.Open,
                    Location = item.Location,
                    LineNumber = item.LineNumber,
                    RedactedSnippet = item.RedactedSnippet,
                    Remediation = item.Remediation,
                    Fingerprint = item.Fingerprint,
                    CweId = item.CweId,
                    OwaspCategory = item.OwaspCategory,
                    CveId = item.CveId,
                    DetectedAtUtc = now
                });
            }

            await repo.CreateScanAsync(scan, ct);
            await repo.ApplyTriageCarryOverAndSaveAsync(scan, project, ct);

            await notifier.NotifyProgressAsync(
                new SentinelGate.Application.DTOs.ScanProgressUpdate(
                    scan.Id,
                    project.Name,
                    ScanStatus.Completed,
                    $"CLI scan ingested — Grade {scan.SecurityGrade} ({scan.SecurityScore}/100)",
                    100,
                    scan.Findings.Count,
                    scan.SecurityScore,
                    scan.SecurityGrade),
                ct);

            await auditLogger.LogAsync(
                actor,
                "CLI_SCAN_INGESTED",
                $"Scan/{scan.Id}",
                $"Ingested CLI scan for '{project.Name}': Grade {scan.SecurityGrade} ({scan.SecurityScore}/100), {scan.Findings.Count} finding(s).",
                ct);

            return Results.Created($"/api/v1/scans/{scan.Id}", new
            {
                scan.Id,
                ProjectId = project.Id,
                ProjectName = project.Name,
                scan.SecurityScore,
                scan.SecurityGrade,
                FindingsCount = scan.Findings.Count,
                NewFindingsCount = scan.Findings.Count(f => f.IsNew),
                DashboardUrl = $"/scans/{scan.Id}"
            });
        }).RequireAuthorization("AnalystOrAdmin");

        return app;
    }
}
