using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SentinelGate.Application.DTOs;
using SentinelGate.Domain.Enums;

namespace SentinelGate.Engines.Roslyn.Rules;

/// <summary>
/// SG-SAST-004 (CWE-338): Detects System.Random used in security-sensitive contexts
/// (tokens, secrets, passwords, salts, OTPs, nonces).
/// </summary>
public sealed class InsecureRandomRule : IRoslynSecurityRule
{
    public string RuleId => "SG-SAST-004";

    private static readonly string[] SecurityKeywords =
    [
        "token", "secret", "salt", "key", "password", "otp", "nonce", "session", "reset", "csrf"
    ];

    public IEnumerable<DetectedFinding> Evaluate(SyntaxNode root, string relativeFilePath, string[] sourceLines)
    {
        foreach (var creation in root.DescendantNodes().OfType<ObjectCreationExpressionSyntax>())
        {
            if (RoslynRuleHelpers.IsSuppressed(creation, sourceLines))
            {
                continue;
            }

            var typeName = creation.Type.ToString().Split('.').Last();
            if (typeName != "Random")
            {
                continue;
            }

            if (IsInSecurityContext(creation))
            {
                yield return new DetectedFinding(
                    RuleId: RuleId,
                    Title: "Non-Cryptographic System.Random Used in Security Context",
                    Description: "System.Random is a predictable PRNG and must not be used to generate tokens, passwords, salts, or security identifiers.",
                    Severity: FindingSeverity.Medium,
                    Category: ScanCategory.StaticCodeAnalysis,
                    Location: relativeFilePath,
                    LineNumber: RoslynRuleHelpers.GetStartLine(creation),
                    RedactedSnippet: RoslynRuleHelpers.GetSnippet(creation, sourceLines),
                    Remediation: "Replace System.Random with System.Security.Cryptography.RandomNumberGenerator.GetBytes() or GetInt32().",
                    CweId: "CWE-338",
                    OwaspCategory: "A02:2021 Cryptographic Failures");
            }
        }
    }

    private static bool IsInSecurityContext(SyntaxNode node)
    {
        var methodName = node.Ancestors().OfType<MethodDeclarationSyntax>().FirstOrDefault()?.Identifier.ValueText ?? string.Empty;
        var varName = node.Ancestors().OfType<VariableDeclaratorSyntax>().FirstOrDefault()?.Identifier.ValueText ?? string.Empty;
        var combined = $"{methodName} {varName}";

        return SecurityKeywords.Any(kw => combined.Contains(kw, StringComparison.OrdinalIgnoreCase));
    }
}
