using System.Net;
using FluentAssertions;
using SentinelGate.Application.DTOs;
using SentinelGate.Application.Interfaces;
using SentinelGate.Domain.Enums;
using SentinelGate.Engines.Scanners;

namespace SentinelGate.UnitTests;

public sealed class DependencyAndHeaderScannerTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), $"sg-dep-test-{Guid.NewGuid():N}");

    public DependencyAndHeaderScannerTests() => Directory.CreateDirectory(_tempDir);

    private sealed class EmptyOsvClient : IOsvVulnerabilityClient
    {
        public Task<IReadOnlyDictionary<PackageDependency, IReadOnlyList<OsvVulnerability>>> QueryVulnerabilitiesAsync(
            IReadOnlyList<PackageDependency> dependencies,
            CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyDictionary<PackageDependency, IReadOnlyList<OsvVulnerability>>>(
                new Dictionary<PackageDependency, IReadOnlyList<OsvVulnerability>>());
    }

    [Fact]
    public async Task DependencyScanner_FindsVulnerableNuGetAndNpmPackagesOffline()
    {
        await File.WriteAllTextAsync(
            Path.Combine(_tempDir, "Legacy.csproj"),
            """
            <Project Sdk="Microsoft.NET.Sdk">
              <ItemGroup>
                <PackageReference Include="Newtonsoft.Json" Version="12.0.3" />
                <PackageReference Include="log4net" Version="2.0.8" />
              </ItemGroup>
            </Project>
            """);

        await File.WriteAllTextAsync(
            Path.Combine(_tempDir, "package.json"),
            """
            {
              "dependencies": {
                "lodash": "^4.17.15"
              }
            }
            """);

        var scanner = new DependencyVulnerabilityScanner(new EmptyOsvClient());
        var result = await scanner.ScanAsync(new ScanRequestContext(
            Guid.NewGuid(), "DepTest", TargetType.LocalDirectory, _tempDir));

        result.Findings.Select(f => f.CveId).Should().Contain(["GHSA-5crp-9r3c-p9vr", "CVE-2018-1285", "CVE-2021-23337"]);
    }

    [Fact]
    public void HttpHeaderScanner_ReturnsZeroFindingsForFullyHardenedHttpsResponse()
    {
        using var response = new HttpResponseMessage(HttpStatusCode.OK);
        response.Headers.TryAddWithoutValidation("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
        response.Headers.TryAddWithoutValidation("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'");
        response.Headers.TryAddWithoutValidation("X-Content-Type-Options", "nosniff");
        response.Headers.TryAddWithoutValidation("X-Frame-Options", "DENY");
        response.Headers.TryAddWithoutValidation("Referrer-Policy", "strict-origin-when-cross-origin");
        response.Headers.TryAddWithoutValidation("Permissions-Policy", "camera=(), microphone=()");

        var findings = HttpSecurityHeaderScanner.EvaluateResponseHeaders(new Uri("https://secure.example.com"), response);

        findings.Should().BeEmpty();
    }

    [Fact]
    public void HttpHeaderScanner_FlagsMissingHeadersAndHttpDowngrade()
    {
        using var response = new HttpResponseMessage(HttpStatusCode.OK);
        response.Headers.TryAddWithoutValidation("X-Powered-By", "ASP.NET");

        var findings = HttpSecurityHeaderScanner.EvaluateResponseHeaders(new Uri("http://insecure.example.com"), response);

        findings.Select(f => f.RuleId).Should().Contain(["SG-HDR-001", "SG-HDR-002", "SG-HDR-003", "SG-HDR-004", "SG-HDR-008"]);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }
}
