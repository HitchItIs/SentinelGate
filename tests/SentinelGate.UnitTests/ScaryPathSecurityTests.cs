using System.IO.Compression;
using System.Text;
using FluentAssertions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using SentinelGate.Application.DTOs;
using SentinelGate.Application.Interfaces;
using SentinelGate.Domain.Enums;
using SentinelGate.Engines.Scanners;
using SentinelGate.Infrastructure.Data;
using SentinelGate.Infrastructure.External;
using SentinelGate.Infrastructure.Security;

namespace SentinelGate.UnitTests;

/// <summary>
/// Adversarial / scary-path security tests proving Zip-Slip rejection,
/// air-gap/rate-limit resilience, and API-key expiry + hash-only persistence.
/// </summary>
public sealed class ScaryPathSecurityTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), $"sg-scary-{Guid.NewGuid():N}");

    public ScaryPathSecurityTests() => Directory.CreateDirectory(_tempRoot);

    private sealed class FailingOsvClient : IOsvVulnerabilityClient
    {
        public Task<IReadOnlyDictionary<PackageDependency, IReadOnlyList<OsvVulnerability>>> QueryVulnerabilitiesAsync(
            IReadOnlyList<PackageDependency> dependencies,
            CancellationToken cancellationToken = default) =>
            throw new HttpRequestException("Simulated air-gap / OSV.dev 429 rate-limit failure");
    }

    [Fact]
    public void ExtractArchiveSafely_BlocksZipSlipPathTraversalAndWritesNothingOutsideRoot()
    {
        var zipPath = Path.Combine(_tempRoot, "malicious.zip");
        var extractDir = Path.Combine(_tempRoot, "sandbox", "extract");
        Directory.CreateDirectory(extractDir);

        var escapedFile = Path.GetFullPath(Path.Combine(extractDir, "..", "..", "pwned.txt"));

        using (var archive = ZipFile.Open(zipPath, ZipArchiveMode.Create))
        {
            var entry = archive.CreateEntry("../../pwned.txt");
            using var writer = new StreamWriter(entry.Open(), Encoding.UTF8);
            writer.Write("malicious payload");
        }

        var act = () => GitHubArchiveDownloader.ExtractArchiveSafely(zipPath, extractDir);

        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*Zip-Slip*");
        File.Exists(escapedFile).Should().BeFalse();
    }

    [Fact]
    public async Task DependencyScanner_DegradesGracefullyToOfflineCatalogWhenOsvIsUnreachable()
    {
        var repoDir = Path.Combine(_tempRoot, "airgap-repo");
        Directory.CreateDirectory(repoDir);

        await File.WriteAllTextAsync(
            Path.Combine(repoDir, "App.csproj"),
            """
            <Project Sdk="Microsoft.NET.Sdk">
              <ItemGroup>
                <PackageReference Include="log4net" Version="2.0.8" />
              </ItemGroup>
            </Project>
            """);

        var scanner = new DependencyVulnerabilityScanner(new FailingOsvClient());
        var result = await scanner.ScanAsync(new ScanRequestContext(
            Guid.NewGuid(), "AirGapApp", TargetType.LocalDirectory, repoDir, EnableOfflineFallback: true));

        result.Findings.Should().ContainSingle(f => f.CveId == "CVE-2018-1285");
    }

    [Fact]
    public async Task ApiKeyService_StoresOnlyHash_AndRejectsExpiredOrRevokedKeys()
    {
        await using var connection = new SqliteConnection("DataSource=:memory:");
        await connection.OpenAsync();

        var options = new DbContextOptionsBuilder<SentinelGateDbContext>()
            .UseSqlite(connection)
            .Options;

        await using var db = new SentinelGateDbContext(options);
        await db.Database.EnsureCreatedAsync();

        var service = new ApiKeyService(db);
        var created = await service.CreateKeyAsync("CI Key", UserRole.Analyst, "admin", expiresInDays: 7);

        // Plaintext key must never be persisted in the database
        var stored = await db.ApiKeys.SingleAsync();
        stored.KeyHash.Should().NotBe(created.PlaintextKey);
        stored.KeyHash.Should().HaveLength(64);
        stored.KeyPrefix.Should().StartWith("sg_live_");

        (await service.ValidateKeyAsync(created.PlaintextKey)).Should().NotBeNull();

        // Simulate key expiration
        stored.ExpiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(-5);
        await db.SaveChangesAsync();
        (await service.ValidateKeyAsync(created.PlaintextKey)).Should().BeNull();

        // Restore expiry, then revoke
        stored.ExpiresAtUtc = DateTimeOffset.UtcNow.AddDays(7);
        await db.SaveChangesAsync();
        (await service.RevokeKeyAsync(stored.Id)).Should().BeTrue();
        (await service.ValidateKeyAsync(created.PlaintextKey)).Should().BeNull();
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempRoot))
        {
            try { Directory.Delete(_tempRoot, recursive: true); } catch { /* ignore cleanup */ }
        }
    }
}
