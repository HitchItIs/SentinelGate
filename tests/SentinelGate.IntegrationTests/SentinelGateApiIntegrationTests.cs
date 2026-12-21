using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using SentinelGate.Domain.Enums;

namespace SentinelGate.IntegrationTests;

public sealed class SentinelGateWebFactory : WebApplicationFactory<Program>
{
    private readonly string _dbPath = Path.Combine(Path.GetTempPath(), $"sentinelgate-int-{Guid.NewGuid():N}.db");
    private readonly string _keysPath = Path.Combine(Path.GetTempPath(), $"sentinelgate-keys-{Guid.NewGuid():N}");

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");
        builder.UseSetting("ConnectionStrings:DefaultConnection", $"Data Source={_dbPath}");
        builder.UseSetting("SentinelGate:DataProtectionKeysPath", _keysPath);
        builder.UseSetting("SentinelGate:SeedInitialDemoScan", "true");
        builder.UseSetting("SentinelGate:TargetValidation:AllowPrivateNetworkTargets", "false");
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (File.Exists(_dbPath))
        {
            try { File.Delete(_dbPath); } catch { /* ignore lock on cleanup */ }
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
        return client;
    }

    [Fact]
    public async Task HealthEndpoint_ReturnsHealthyAndHardenedSecurityHeaders()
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

    [Fact]
    public async Task AuthenticatedAdmin_CanVerifyAuditChainAndRejectSsrfTarget()
    {
        using var client = await CreateAuthenticatedClientAsync("admin", "SentinelAdmin!2026");

        var verifyResp = await client.GetAsync("/api/v1/audit/verify");
        verifyResp.StatusCode.Should().Be(HttpStatusCode.OK);
        var verifyBody = await verifyResp.Content.ReadAsStringAsync();
        verifyBody.Should().Contain("\"isValid\":true");

        // SSRF guard must block AWS/cloud metadata endpoint
        var ssrfResp = await client.PostAsJsonAsync("/api/v1/projects", new
        {
            Name = "Blocked Metadata Target",
            Description = "Should be rejected by SSRF guard",
            TargetType = TargetType.HttpEndpoint,
            TargetLocation = "http://169.254.169.254/latest/meta-data/"
        });

        ssrfResp.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task ScopedApiKey_AuthenticatesCliIngest_CarriesOverTriage_AndStopsAfterRevocation()
    {
        using var adminClient = await CreateAuthenticatedClientAsync("admin", "SentinelAdmin!2026");

        // 1. Issue a scoped Analyst API key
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

        // 2. Upload Scan #1 via X-Api-Key (no browser cookies!)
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

        // 3. Triage finding as FalsePositive via Admin API
        var scan1Detail = await adminClient.GetFromJsonAsync<JsonElement>($"/api/v1/scans/{scan1Id}");
        var findingId = scan1Detail.GetProperty("findings")[0].GetProperty("id").GetGuid();

        var triageResp = await adminClient.PatchAsJsonAsync($"/api/v1/findings/{findingId}/triage", new
        {
            Status = FindingStatus.FalsePositive,
            Note = "Verified parameterized wrapper"
        });
        triageResp.StatusCode.Should().Be(HttpStatusCode.OK);

        // 4. Upload Scan #2 with the same fingerprint -> must carry over FalsePositive & score 100/A+!
        var ingest2 = await cliClient.PostAsJsonAsync("/api/v1/scans/ingest", ingestPayload);
        ingest2.StatusCode.Should().Be(HttpStatusCode.Created);
        using var scan2Doc = JsonDocument.Parse(await ingest2.Content.ReadAsStringAsync());
        scan2Doc.RootElement.GetProperty("newFindingsCount").GetInt32().Should().Be(0);
        scan2Doc.RootElement.GetProperty("securityScore").GetInt32().Should().Be(100);
        scan2Doc.RootElement.GetProperty("securityGrade").GetString().Should().Be("A+");

        // 5. Revoke API key -> subsequent CLI call must be rejected (401 Unauthorized)
        var revokeResp = await adminClient.DeleteAsync($"/api/v1/api-keys/{keyId}");
        revokeResp.StatusCode.Should().Be(HttpStatusCode.NoContent);

        var rejectedResp = await cliClient.PostAsJsonAsync("/api/v1/scans/ingest", ingestPayload);
        rejectedResp.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task ViewerRole_IsForbiddenFromCreatingTargets()
    {
        using var client = await CreateAuthenticatedClientAsync("viewer", "ViewerDemo!2026");

        var readResp = await client.GetAsync("/api/v1/projects");
        readResp.StatusCode.Should().Be(HttpStatusCode.OK);

        var createResp = await client.PostAsJsonAsync("/api/v1/projects", new
        {
            Name = "Unauthorized Target",
            Description = "Should fail for viewer role",
            TargetType = TargetType.DemoVulnerableLab,
            TargetLocation = "builtin://demo-lab"
        });

        createResp.StatusCode.Should().BeOneOf(HttpStatusCode.Forbidden, HttpStatusCode.Redirect);
    }
}
