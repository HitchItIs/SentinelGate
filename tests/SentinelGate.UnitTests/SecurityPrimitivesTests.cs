using System.Text.Json;
using FluentAssertions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using SentinelGate.Application.Services;
using SentinelGate.Domain.Entities;
using SentinelGate.Domain.Enums;
using SentinelGate.Infrastructure.Data;
using SentinelGate.Infrastructure.Security;

namespace SentinelGate.UnitTests;

public sealed class SecurityPrimitivesTests
{
    [Fact]
    public void PasswordHasher_GeneratesUniqueSaltsAndVerifiesCorrectly()
    {
        var hasher = new PasswordHasherService();
        var (hash1, salt1) = hasher.HashPassword("MyStrongPassword!2026");
        var (hash2, salt2) = hasher.HashPassword("MyStrongPassword!2026");

        salt1.Should().NotBe(salt2);
        hash1.Should().NotBe(hash2);
        hasher.VerifyPassword("MyStrongPassword!2026", hash1, salt1).Should().BeTrue();
        hasher.VerifyPassword("WrongPassword", hash1, salt1).Should().BeFalse();
    }

    [Fact]
    public async Task HashChainedAuditLogger_DetectsRetroactiveDatabaseTampering()
    {
        await using var connection = new SqliteConnection("DataSource=:memory:");
        await connection.OpenAsync();

        var options = new DbContextOptionsBuilder<SentinelGateDbContext>()
            .UseSqlite(connection)
            .Options;

        await using var db = new SentinelGateDbContext(options);
        await db.Database.EnsureCreatedAsync();

        var logger = new HashChainedAuditLogger(db);
        await logger.LogAsync("admin", "LOGIN_SUCCESS", "Auth", "Initial login");
        await logger.LogAsync("admin", "SCAN_QUEUED", "Scan/1", "Queued production scan");
        await logger.LogAsync("analyst", "FINDING_TRIAGED", "Finding/7", "Marked as mitigated");

        var validCheck = await logger.VerifyChainIntegrityAsync();
        validCheck.IsValid.Should().BeTrue();
        validCheck.TotalEntries.Should().Be(3);

        // Simulate an attacker directly tampering with entry #2 in SQLite
        var targetEntry = await db.AuditLogs.OrderBy(e => e.Id).Skip(1).FirstAsync();
        targetEntry.Details = "Tampered log details";
        await db.SaveChangesAsync();

        var tamperedCheck = await logger.VerifyChainIntegrityAsync();
        tamperedCheck.IsValid.Should().BeFalse();
        tamperedCheck.BrokenAtEntryId.Should().Be(targetEntry.Id);
    }

    [Fact]
    public void SarifReportExporter_ProducesValidSarif210Json()
    {
        var scan = new SecurityScan
        {
            Status = ScanStatus.Completed,
            SecurityScore = 75,
            SecurityGrade = "C",
            Findings =
            [
                new SecurityFinding
                {
                    RuleId = "SG-SAST-001",
                    Title = "SQL Injection",
                    Description = "Interpolated SQL query",
                    Severity = FindingSeverity.Critical,
                    Category = ScanCategory.StaticCodeAnalysis,
                    Location = "OrderController.cs",
                    LineNumber = 14,
                    Remediation = "Use parameterized queries.",
                    Fingerprint = "abc123def456"
                }
            ]
        };

        var json = SarifReportExporter.Export(scan, "DemoApp");
        using var doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("version").GetString().Should().Be("2.1.0");
        var runs = doc.RootElement.GetProperty("runs");
        runs.GetArrayLength().Should().Be(1);
        runs[0].GetProperty("results").GetArrayLength().Should().Be(1);
        runs[0].GetProperty("results")[0].GetProperty("level").GetString().Should().Be("error");
    }
}
