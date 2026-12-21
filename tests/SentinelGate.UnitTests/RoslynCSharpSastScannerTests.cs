// sentinel-ignore-file
using FluentAssertions;
using SentinelGate.Application.DTOs;
using SentinelGate.Domain.Enums;
using SentinelGate.Engines.Roslyn;
using SentinelGate.Engines.Roslyn.Rules;

namespace SentinelGate.UnitTests;

public sealed class RoslynCSharpSastScannerTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), $"sg-roslyn-test-{Guid.NewGuid():N}");

    public RoslynCSharpSastScannerTests() => Directory.CreateDirectory(_tempDir);

    private static RoslynCSharpSastScanner CreateScanner() => new(
    [
        new SqlInjectionRule(),
        new TlsCertificateBypassRule(),
        new WeakCryptographyRule(),
        new InsecureRandomRule(),
        new CommandInjectionRule(),
        new UnsafeDeserializationRule(),
        new XxeDtdProcessingRule(),
        new PermissiveCorsRule(),
        new OpenRedirectRule()
    ]);

    [Fact]
    public async Task ScanAsync_DetectsOwaspTop10CSharpAntiPatternsViaAst()
    {
        await File.WriteAllTextAsync(
            Path.Combine(_tempDir, "VulnerableService.cs"),
            """
            using System.Diagnostics;
            using System.Security.Cryptography;
            using System.Xml;

            public class VulnerableService
            {
                public void Query(string id) =>
                    db.Users.FromSqlRaw(
                        $"SELECT * FROM Users WHERE Id = {id}");

                public byte[] Hash(byte[] data) => MD5.HashData(data);

                public void BypassTls()
                {
                    var handler = new HttpClientHandler
                    {
                        ServerCertificateCustomValidationCallback = (_, _, _, _) => true
                    };
                }

                public string GenerateResetToken()
                {
                    var rng = new Random();
                    return rng.Next().ToString();
                }

                public XmlReaderSettings UnsafeXml() => new() { DtdProcessing = DtdProcessing.Parse };
            }
            """);

        var scanner = CreateScanner();
        var result = await scanner.ScanAsync(new ScanRequestContext(
            Guid.NewGuid(), "RoslynTest", TargetType.LocalDirectory, _tempDir));

        result.Findings.Select(f => f.RuleId).Should().Contain([
            "SG-SAST-001", "SG-SAST-002", "SG-SAST-003", "SG-SAST-004", "SG-SAST-007"
        ]);
    }

    [Fact]
    public async Task ScanAsync_IgnoresCommentsAndStringLiteralsWithoutFalsePositives()
    {
        await File.WriteAllTextAsync(
            Path.Combine(_tempDir, "SafeDocumentation.cs"),
            """
            public class SafeDocumentation
            {
                // Example comment mentioning MD5.Create() and FromSqlRaw($"SELECT {x}")
                public string HelpText => "Never use BinaryFormatter or AllowAnyOrigin() or DtdProcessing.Parse";

                public int RollDice()
                {
                    var dice = new Random();
                    return dice.Next(1, 7);
                }
            }
            """);

        var scanner = CreateScanner();
        var result = await scanner.ScanAsync(new ScanRequestContext(
            Guid.NewGuid(), "SafeTest", TargetType.LocalDirectory, _tempDir));

        result.Findings.Should().BeEmpty();
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }
}
