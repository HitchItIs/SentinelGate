// sentinel-ignore-file
using FluentAssertions;
using SentinelGate.Application.DTOs;
using SentinelGate.Domain.Enums;
using SentinelGate.Engines.Scanners;

namespace SentinelGate.UnitTests;

public sealed class SecretDetectionScannerTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), $"sg-secret-test-{Guid.NewGuid():N}");

    public SecretDetectionScannerTests() => Directory.CreateDirectory(_tempDir);

    [Fact]
    public async Task ScanAsync_DetectsKnownSecretsAndRedactsSnippets()
    {
        var rawAwsKey = "AKIA" + "IOSFODNN7TESTKEY";
        var ignoredAwsKey = "AKIA" + "IOSFODNN7TESTKE2";
        await File.WriteAllTextAsync(
            Path.Combine(_tempDir, "appsettings.json"),
            $$"""
            {
              "AwsKey": "{{rawAwsKey}}",
              "Connection": "Server=localhost;Password=SuperSecretPassword123!",
              "Ignored": "{{ignoredAwsKey}}" // sentinel-ignore
            }
            """);

        var scanner = new SecretDetectionScanner();
        var result = await scanner.ScanAsync(new ScanRequestContext(
            Guid.NewGuid(), "Test", TargetType.LocalDirectory, _tempDir));

        result.Findings.Should().Contain(f => f.RuleId == "SG-SEC-001" && f.Severity == FindingSeverity.Critical);
        result.Findings.Should().Contain(f => f.RuleId == "SG-SEC-005" && f.Severity == FindingSeverity.High);
        result.Findings.Should().HaveCount(2);

        // Verify the raw secret is NEVER leaked into the dashboard snippet
        result.Findings.Should().AllSatisfy(f =>
            f.RedactedSnippet.Should().NotContain(rawAwsKey));
    }

    [Fact]
    public async Task ScanAsync_DetectsModernAiSaasKeysAndCamelCaseVariables()
    {
        var openAiKey = "sk-" + "proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd";
        var anthropicKey = "sk-" + "ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd";
        var hfToken = "hf_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";

        await File.WriteAllTextAsync(
            Path.Combine(_tempDir, "AiClient.cs"),
            $$"""
            public class AiClient
            {
                private const string OpenAi = "{{openAiKey}}";
                private const string Claude = "{{anthropicKey}}";
                private const string Hugging = "{{hfToken}}";
                private const string myCustomApiKey = "9f82aK!mPq7#vLx4@zRn2$wYt6";
            }
            """);

        var scanner = new SecretDetectionScanner();
        var result = await scanner.ScanAsync(new ScanRequestContext(
            Guid.NewGuid(), "AiKeysTest", TargetType.LocalDirectory, _tempDir));

        result.Findings.Select(f => f.RuleId).Should().Contain(["SG-SEC-011", "SG-SEC-012", "SG-SEC-013", "SG-SEC-010"]);
    }

    [Fact]
    public void CalculateShannonEntropy_DistinguishesRandomSecretFromLowEntropyString()
    {
        var low = SecretDetectionScanner.CalculateShannonEntropy("aaaaaaaaaaaaaaaaaaaa");
        var high = SecretDetectionScanner.CalculateShannonEntropy("9f82aK!mPq7#vLx4@zRn2$wYt6");

        low.Should().Be(0);
        high.Should().BeGreaterThan(4.0);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }
}
