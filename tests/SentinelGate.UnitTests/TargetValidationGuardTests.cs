using System.Net;
using FluentAssertions;
using SentinelGate.Application.Security;
using SentinelGate.Domain.Enums;

namespace SentinelGate.UnitTests;

public sealed class TargetValidationGuardTests
{
    private sealed class FakeDnsResolver(Dictionary<string, IPAddress[]> map) : IDnsResolver
    {
        public Task<IPAddress[]> ResolveHostAddressesAsync(string host, CancellationToken cancellationToken = default) =>
            Task.FromResult(map.TryGetValue(host, out var ips) ? ips : []);
    }

    [Theory]
    [InlineData("http://169.254.169.254/latest/meta-data/")]
    [InlineData("http://127.0.0.1:8080/admin")]
    [InlineData("http://localhost:5000")]
    [InlineData("http://10.0.0.5/internal")]
    [InlineData("http://192.168.1.1/router")]
    [InlineData("http://[::1]:8080")]
    [InlineData("file:///etc/passwd")]
    public async Task ValidateAsync_ProductionPolicyBlocksSsrfTargets(string targetUrl)
    {
        var guard = new TargetValidationGuard(
            new TargetValidationOptions { AllowPrivateNetworkTargets = false },
            new FakeDnsResolver(new()));

        var result = await guard.ValidateAsync(TargetType.HttpEndpoint, targetUrl);

        result.IsAllowed.Should().BeFalse();
        result.Reason.Should().NotBeNullOrWhiteSpace();
    }

    [Fact]
    public async Task ValidateAsync_BlocksDnsRebindingToPrivateOrIpv4MappedIp()
    {
        var dns = new FakeDnsResolver(new()
        {
            ["evil-rebind.example"] = [IPAddress.Parse("::ffff:169.254.169.254")]
        });

        var guard = new TargetValidationGuard(
            new TargetValidationOptions { AllowPrivateNetworkTargets = false },
            dns);

        var result = await guard.ValidateAsync(TargetType.HttpEndpoint, "https://evil-rebind.example");

        result.IsAllowed.Should().BeFalse();
        result.Reason.Should().Contain("SSRF");
    }

    [Fact]
    public async Task ValidateAsync_AllowsPublicDnsResolvedHttpsEndpoint()
    {
        var dns = new FakeDnsResolver(new()
        {
            ["public.example.com"] = [IPAddress.Parse("93.184.216.34")]
        });

        var guard = new TargetValidationGuard(
            new TargetValidationOptions { AllowPrivateNetworkTargets = false },
            dns);

        var result = await guard.ValidateAsync(TargetType.HttpEndpoint, "https://public.example.com");

        result.IsAllowed.Should().BeTrue();
    }

    [Fact]
    public async Task ValidateAsync_EnforcesAllowedScanRootsAndBlocksPathTraversal()
    {
        var allowedRoot = Path.Combine(Path.GetTempPath(), "SentinelGateAllowedRoot");
        var insidePath = Path.Combine(allowedRoot, "MyRepo");
        var escapePath = Path.Combine(allowedRoot, "..", "OutsideRepo");

        var guard = new TargetValidationGuard(
            new TargetValidationOptions
            {
                EnforcePathContainment = true,
                AllowedScanRoots = [allowedRoot]
            },
            new FakeDnsResolver(new()));

        (await guard.ValidateAsync(TargetType.LocalDirectory, insidePath)).IsAllowed.Should().BeTrue();
        (await guard.ValidateAsync(TargetType.LocalDirectory, escapePath)).IsAllowed.Should().BeFalse();
    }

    [Theory]
    [InlineData("https://github.com/HitchItIs/SentinelGate", true)]
    [InlineData("https://github.com/dotnet/runtime.git", true)]
    [InlineData("https://github.com/HitchItIs/SentinelGate/tree/main", true)]
    [InlineData("http://github.com/HitchItIs/SentinelGate", false)]
    [InlineData("https://evil.example/HitchItIs/SentinelGate", false)]
    [InlineData("file:///etc/passwd", false)]
    public async Task ValidateAsync_ValidatesGitHubRepositoryUrls(string url, bool expectedAllowed)
    {
        var guard = new TargetValidationGuard(new TargetValidationOptions(), new FakeDnsResolver(new()));

        var result = await guard.ValidateAsync(TargetType.GitRepository, url);

        result.IsAllowed.Should().Be(expectedAllowed);
    }
}
