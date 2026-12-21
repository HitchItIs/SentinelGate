using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SentinelGate.Domain.Enums;
using SentinelGate.Infrastructure.Data;
using SentinelGate.Web.Endpoints;

namespace SentinelGate.IntegrationTests;

public sealed class SentinelGateWebFactory : WebApplicationFactory<Program>
{
    public string DbPath { get; } = Path.Combine(Path.GetTempPath(), $"sentinelgate-int-{Guid.NewGuid():N}.db");
    private readonly string _keysPath = Path.Combine(Path.GetTempPath(), $"sentinelgate-keys-{Guid.NewGuid():N}");

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");
        builder.UseSetting("ConnectionStrings:DefaultConnection", $"Data Source={DbPath}");
        builder.UseSetting("SentinelGate:DataProtectionKeysPath", _keysPath);
        builder.UseSetting("SentinelGate:DemoMode", "true");
        builder.UseSetting("SentinelGate:SeedInitialDemoScan", "true");
        builder.UseSetting("SentinelGate:TargetValidation:AllowPrivateNetworkTargets", "false");
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (File.Exists(DbPath))
        {
            try { File.Delete(DbPath); } catch { /* ignore lock on cleanup */ }
        }
        if (Directory.Exists(_keysPath))
        {
            try { Directory.Delete(_keysPath, recursive: true); } catch { /* ignore cleanup */ }
        }
    }
}

public sealed class ProductionSafeDefaultsWebFactory : WebApplicationFactory<Program>
{
    private readonly string _dbPath = Path.Combine(Path.GetTempPath(), $"sentinelgate-prod-{Guid.NewGuid():N}.db");
    private readonly string _keysPath = Path.Combine(Path.GetTempPath(), $"sentinelgate-prod-keys-{Guid.NewGuid():N}");

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Production");
        builder.UseSetting("ConnectionStrings:DefaultConnection", $"Data Source={_dbPath}");
        builder.UseSetting("SentinelGate:DataProtectionKeysPath", _keysPath);
        builder.UseSetting("SentinelGate:DemoMode", "false");
        builder.UseSetting("SentinelGate:SeedInitialDemoScan", "false");
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (File.Exists(_dbPath))
        {
            try { File.Delete(_dbPath); } catch { /* ignore cleanup */ }
        }
        if (Directory.Exists(_keysPath))
        {
            try { Directory.Delete(_keysPath, recursive: true); } catch { /* ignore cleanup */ }
        }
    }
}

public sealed class SentinelGateApiIntegrationTests(SentinelGateWebFactory factory)
    : IClassFixture<SentinelGateWebFactory>
{
    private async Task<HttpClient> CreateAuthenticatedClientAsync(string username, string password)
    {
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            HandleCookies = true
        });

        var loginResp = await client.PostAsync("/auth/login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["username"] = username,
            ["password"] = password,
            ["returnUrl"] = "/"
        }));

        loginResp.StatusCode.Should().Be(HttpStatusCode.Redirect);
        loginResp.Headers.Location?.ToString().Should().Be("/");
        return client;
    }

    [Fact]
    public async Task HealthEndpoint_ReturnsHardenedHeaders_AndBlazorStaticAssetsWork()
    {
        using var client = factory.CreateClient();

        var response = await client.GetAsync("/health");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        response.Headers.GetValues("X-Content-Type-Options").Should().Contain("nosniff");
        response.Headers.GetValues("X-Frame-Options").Should().Contain("DENY");
        response.Headers.Contains("Content-Security-Policy").Should().BeTrue();
        response.Headers.Contains("Referrer-Policy").Should().BeTrue();
        response.Headers.Contains("Permissions-Policy").Should().BeTrue();

        var blazorScript = await client.GetAsync("/_framework/blazor.web.js");
        blazorScript.StatusCode.Should().Be(HttpStatusCode.OK);

        // Verify ForwardedHeadersOptions restricts proxy hops and never clears KnownProxies blindly
        var forwarded = factory.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<Microsoft.AspNetCore.Builder.ForwardedHeadersOptions>>().Value;
        forwarded.ForwardLimit.Should().Be(1);
        forwarded.KnownProxies.Should().NotBeEmpty();
    }

    [Fact]
    public void WebEndpoints_NeverBypassApplicationLayerToReferenceDbContextDirectly()
    {
        var endpointAssembly = typeof(SentinelApiEndpoints).Assembly;
        var webNonStartupTypes = endpointAssembly.GetTypes()
            .Where(t => t.Namespace is not null &&
                        (t.Namespace.Contains(".Endpoints") || t.Namespace.Contains(".Components")));

        foreach (var type in webNonStartupTypes)
        {
            var fields = type.GetFields(System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Public);
            fields.Select(f => f.FieldType).Should().NotContain(typeof(SentinelGateDbContext),
                because: $"{type.Name} must use Application interfaces instead of SentinelGateDbContext directly.");
        }
    }

    [Fact]
    public async Task ProtectedApi_RedirectsWhenUnauthenticated()
    {
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false
        });

        var response = await client.GetAsync("/api/v1/projects");

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        response.Headers.Location?.ToString().Should().Contain("/login");
    }

    [Theory]
    [InlineData("http://169.254.169.254/latest/meta-data/")]
    [InlineData("http://[::ffff:127.0.0.1]:8080/admin")]
    [InlineData("http://0.0.0.0/internal")]
    [InlineData("http://127.0.0.1:5000/health")]
    public async Task AuthenticatedAdmin_BlocksSsrfBypassAttempts(string ssrfUrl)
    {
        using var client = await CreateAuthenticatedClientAsync("admin", "SentinelAdmin!2026");

        var ssrfResp = await client.PostAsJsonAsync("/api/v1/projects", new
        {
            Name = "Blocked SSRF Target",
            Description = "Should be rejected by SSRF guard",
            TargetType = TargetType.HttpEndpoint,
            TargetLocation = ssrfUrl
        });

        ssrfResp.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task ScopedApiKey_AuthenticatesCliIngest_CarriesOverTriage_AndStopsAfterRevocation()
    {
        using var adminClient = await CreateAuthenticatedClientAsync("admin", "SentinelAdmin!2026");

        var keyResp = await adminClient.PostAsJsonAsync("/api/v1/api-keys", new
        {
            Name = "Integration CI Key",
            Role = UserRole.Analyst,
            ExpiresInDays = 30
        });
        keyResp.StatusCode.Should().Be(HttpStatusCode.Created);

        using var keyDoc = JsonDocument.Parse(await keyResp.Content.ReadAsStringAsync());
        var keyId = keyDoc.RootElement.GetProperty("id").GetGuid();
        var plaintextKey = keyDoc.RootElement.GetProperty("plaintextKey").GetString()!;
        plaintextKey.Should().StartWith("sg_live_");

        using var cliClient = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        cliClient.DefaultRequestHeaders.Add("X-Api-Key", plaintextKey);

        var ingestPayload = new
        {
            projectName = "CLI-Pipeline-App",
            targetType = "LocalDirectory",
            targetLocation = "cli://github-actions",
            filesScanned = 12,
            rulesEvaluated = 20,
            findings = new[]
            {
                new
                {
                    ruleId = "SG-SAST-001",
                    title = "SQL Injection",
                    description = "Interpolated SQL",
                    severity = "Critical",
                    category = "StaticCodeAnalysis",
                    location = "Orders.cs",
                    lineNumber = 42,
                    redactedSnippet = "db.FromSqlRaw($\"...\")",
                    remediation = "Use parameters",
                    fingerprint = "fp_carryover_test_001",
                    cweId = "CWE-89",
                    owaspCategory = "A03:2021 Injection",
                    cveId = (string?)null
                }
            }
        };

        var ingest1 = await cliClient.PostAsJsonAsync("/api/v1/scans/ingest", ingestPayload);
        ingest1.StatusCode.Should().Be(HttpStatusCode.Created);
        using var scan1Doc = JsonDocument.Parse(await ingest1.Content.ReadAsStringAsync());
        var scan1Id = scan1Doc.RootElement.GetProperty("id").GetGuid();
        scan1Doc.RootElement.GetProperty("newFindingsCount").GetInt32().Should().Be(1);

        var scan1Detail = await adminClient.GetFromJsonAsync<JsonElement>($"/api/v1/scans/{scan1Id}");
        var findingId = scan1Detail.GetProperty("findings")[0].GetProperty("id").GetGuid();

        var triageResp = await adminClient.PatchAsJsonAsync($"/api/v1/findings/{findingId}/triage", new
        {
            Status = FindingStatus.FalsePositive,
            Note = "Verified parameterized wrapper"
        });
        triageResp.StatusCode.Should().Be(HttpStatusCode.OK);

        // Scan #2 with same fingerprint must carry over FalsePositive & score 100/A+
        var ingest2 = await cliClient.PostAsJsonAsync("/api/v1/scans/ingest", ingestPayload);
        ingest2.StatusCode.Should().Be(HttpStatusCode.Created);
        using var scan2Doc = JsonDocument.Parse(await ingest2.Content.ReadAsStringAsync());
        scan2Doc.RootElement.GetProperty("newFindingsCount").GetInt32().Should().Be(0);
        scan2Doc.RootElement.GetProperty("securityScore").GetInt32().Should().Be(100);
        scan2Doc.RootElement.GetProperty("securityGrade").GetString().Should().Be("A+");

        // Revoke API key -> subsequent CLI call must return 401 Unauthorized
        var revokeResp = await adminClient.DeleteAsync($"/api/v1/api-keys/{keyId}");
        revokeResp.StatusCode.Should().Be(HttpStatusCode.NoContent);

        var rejectedResp = await cliClient.PostAsJsonAsync("/api/v1/scans/ingest", ingestPayload);
        rejectedResp.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task AnalystCannotEscalateToAdminKey_AndViewerCannotCreateTargets()
    {
        using var analystClient = await CreateAuthenticatedClientAsync("analyst", "AnalystDemo!2026");

        var escalateResp = await analystClient.PostAsJsonAsync("/api/v1/api-keys", new
        {
            Name = "Attempted Admin Key",
            Role = UserRole.Admin,
            ExpiresInDays = 30
        });
        escalateResp.StatusCode.Should().BeOneOf(HttpStatusCode.Forbidden, HttpStatusCode.Redirect);

        using var viewerClient = await CreateAuthenticatedClientAsync("viewer", "ViewerDemo!2026");
        var readResp = await viewerClient.GetAsync("/api/v1/projects");
        readResp.StatusCode.Should().Be(HttpStatusCode.OK);

        var createResp = await viewerClient.PostAsJsonAsync("/api/v1/projects", new
        {
            Name = "Unauthorized Target",
            Description = "Should fail for viewer role",
            TargetType = TargetType.DemoVulnerableLab,
            TargetLocation = "builtin://demo-lab"
        });
        createResp.StatusCode.Should().BeOneOf(HttpStatusCode.Forbidden, HttpStatusCode.Redirect);
    }
}

public sealed class AuditTamperAndProductionDefaultsTests
{
    [Fact]
    public async Task AuditVerifyEndpoint_DetectsDirectDatabaseTampering()
    {
        using var factory = new SentinelGateWebFactory();
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            HandleCookies = true
        });

        await client.PostAsync("/auth/login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["username"] = "admin",
            ["password"] = "SentinelAdmin!2026",
            ["returnUrl"] = "/"
        }));

        var before = await client.GetFromJsonAsync<JsonElement>("/api/v1/audit/verify");
        before.GetProperty("isValid").GetBoolean().Should().BeTrue();

        // Simulate an attacker directly altering a persisted audit row in SQLite
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SentinelGateDbContext>();
            var firstEntry = await db.AuditLogs.OrderBy(a => a.Id).FirstAsync();
            firstEntry.Details = "TAMPERED_BY_ATTACKER";
            await db.SaveChangesAsync();
        }

        var after = await client.GetFromJsonAsync<JsonElement>("/api/v1/audit/verify");
        after.GetProperty("isValid").GetBoolean().Should().BeFalse();
        after.GetProperty("brokenAtEntryId").GetInt64().Should().BeGreaterThan(0);
    }

    [Fact]
    public async Task ProductionMode_WithDemoModeFalse_DoesNotSeedDemoAccountsOrLeakPasswordsOnLoginPage()
    {
        using var factory = new ProductionSafeDefaultsWebFactory();
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false
        });

        var loginHtml = await client.GetStringAsync("/login");
        loginHtml.Should().NotContain("SentinelAdmin!2026");
        loginHtml.Should().NotContain("AnalystDemo!2026");

        var attempt = await client.PostAsync("/auth/login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["username"] = "admin",
            ["password"] = "SentinelAdmin!2026",
            ["returnUrl"] = "/"
        }));

        attempt.StatusCode.Should().Be(HttpStatusCode.Redirect);
        attempt.Headers.Location?.ToString().Should().Contain("error=invalid");
    }
}
