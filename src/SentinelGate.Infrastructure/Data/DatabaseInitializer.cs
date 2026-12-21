using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SentinelGate.Application.Interfaces;
using SentinelGate.Application.Services;
using SentinelGate.Domain.Entities;
using SentinelGate.Domain.Enums;

namespace SentinelGate.Infrastructure.Data;

public static class DatabaseInitializer
{
    public static async Task InitializeAndSeedAsync(
        IServiceProvider serviceProvider,
        SentinelGateRuntimeOptions runtimeOptions)
    {
        using var scope = serviceProvider.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SentinelGateDbContext>();
        var hasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();
        var auditLogger = scope.ServiceProvider.GetRequiredService<IAuditLogger>();
        var logger = scope.ServiceProvider.GetRequiredService<ILoggerFactory>().CreateLogger("DatabaseInitializer");

        await db.Database.MigrateAsync();

        if (!await db.Users.AnyAsync())
        {
            if (runtimeOptions.DemoMode)
            {
                var (adminHash, adminSalt) = hasher.HashPassword("SentinelAdmin!2026");
                var (analystHash, analystSalt) = hasher.HashPassword("AnalystDemo!2026");
                var (viewerHash, viewerSalt) = hasher.HashPassword("ViewerDemo!2026");

                db.Users.AddRange(
                    new UserAccount
                    {
                        Username = "admin",
                        DisplayName = "Security Admin",
                        Email = "admin@sentinelgate.local",
                        Role = UserRole.Admin,
                        PasswordHash = adminHash,
                        PasswordSalt = adminSalt
                    },
                    new UserAccount
                    {
                        Username = "analyst",
                        DisplayName = "AppSec Analyst",
                        Email = "analyst@sentinelgate.local",
                        Role = UserRole.Analyst,
                        PasswordHash = analystHash,
                        PasswordSalt = analystSalt
                    },
                    new UserAccount
                    {
                        Username = "viewer",
                        DisplayName = "Compliance Auditor",
                        Email = "viewer@sentinelgate.local",
                        Role = UserRole.Viewer,
                        PasswordHash = viewerHash,
                        PasswordSalt = viewerSalt
                    });

                await db.SaveChangesAsync();

                await auditLogger.LogAsync(
                    actor: "system",
                    action: "DEMO_BOOTSTRAP",
                    resource: "SentinelGate",
                    details: "DemoMode enabled: initialized SQLite migrations, demo RBAC accounts, and SHA-256 audit chain.");
            }
            else if (!string.IsNullOrWhiteSpace(runtimeOptions.BootstrapAdminPassword))
            {
                var adminUsername = string.IsNullOrWhiteSpace(runtimeOptions.BootstrapAdminUsername)
                    ? "admin"
                    : runtimeOptions.BootstrapAdminUsername.Trim();
                var (hash, salt) = hasher.HashPassword(runtimeOptions.BootstrapAdminPassword);

                db.Users.Add(new UserAccount
                {
                    Username = adminUsername,
                    DisplayName = "Administrator",
                    Email = $"{adminUsername}@sentinelgate.local",
                    Role = UserRole.Admin,
                    PasswordHash = hash,
                    PasswordSalt = salt
                });
                await db.SaveChangesAsync();

                await auditLogger.LogAsync(
                    actor: "system",
                    action: "PRODUCTION_BOOTSTRAP",
                    resource: "SentinelGate",
                    details: $"Initialized production database with operator-supplied Admin '{adminUsername}'.");
            }
            else
            {
                logger.LogWarning(
                    "SentinelGate started with DemoMode=false and no users exist. Set SentinelGate__BootstrapAdminPassword to create an initial Admin account, or opt into SentinelGate__DemoMode=true for local evaluation.");
            }
        }

        if (runtimeOptions.DemoMode && !await db.Projects.AnyAsync())
        {
            var demoProject = new ProjectTarget
            {
                Name = "Demo Vulnerable Microservice",
                Description = "Built-in intentionally vulnerable .NET + npm lab demonstrating secret detection, Roslyn SAST, and CVE scanning.",
                TargetType = TargetType.DemoVulnerableLab,
                TargetLocation = "builtin://demo-lab"
            };

            var selfAuditProject = new ProjectTarget
            {
                Name = "SentinelGate Repository Self-Check",
                Description = "Scans the active SentinelGate workspace itself to verify clean security posture.",
                TargetType = TargetType.LocalDirectory,
                TargetLocation = Directory.GetCurrentDirectory()
            };

            db.Projects.AddRange(demoProject, selfAuditProject);
            await db.SaveChangesAsync();

            if (runtimeOptions.SeedInitialDemoScan)
            {
                try
                {
                    var orchestrator = scope.ServiceProvider.GetRequiredService<ScanOrchestrator>();
                    var initialScan = new SecurityScan
                    {
                        ProjectTargetId = demoProject.Id,
                        TriggeredBy = "system-seed",
                        Status = ScanStatus.Queued
                    };

                    db.Scans.Add(initialScan);
                    await db.SaveChangesAsync();

                    await orchestrator.ExecuteScanAsync(initialScan, demoProject);
                    await db.SaveChangesAsync();

                    await auditLogger.LogAsync(
                        actor: "system-seed",
                        action: "BASELINE_SCAN_COMPLETED",
                        resource: $"Scan/{initialScan.Id}",
                        details: $"Seeded initial Demo Vulnerable Lab scan: Grade {initialScan.SecurityGrade} ({initialScan.SecurityScore}/100), {initialScan.Findings.Count} findings.");
                }
                catch (Exception ex)
                {
                    logger.LogWarning(ex, "Initial baseline demo scan skipped during startup.");
                }
            }
        }
    }
}
