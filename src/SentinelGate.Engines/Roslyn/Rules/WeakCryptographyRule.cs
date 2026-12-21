using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SentinelGate.Application.DTOs;
using SentinelGate.Domain.Enums;

namespace SentinelGate.Engines.Roslyn.Rules;

/// <summary>
/// SG-SAST-003 (CWE-327): Detects broken or deprecated cryptographic primitives (MD5, SHA1, DES, TripleDES, RC2).
/// </summary>
public sealed class WeakCryptographyRule : IRoslynSecurityRule
{
    public string RuleId => "SG-SAST-003";

    private static readonly HashSet<string> WeakStaticTypes = new(StringComparer.Ordinal)
    {
        "MD5", "SHA1", "DES", "TripleDES", "RC2"
    };

    private static readonly HashSet<string> WeakLegacyConstructors = new(StringComparer.Ordinal)
    {
        "MD5CryptoServiceProvider", "SHA1Managed", "SHA1CryptoServiceProvider", "DESCryptoServiceProvider", "RC2CryptoServiceProvider"
    };

    public IEnumerable<DetectedFinding> Evaluate(SyntaxNode root, string relativeFilePath, string[] sourceLines)
    {
        foreach (var invocation in root.DescendantNodes().OfType<InvocationExpressionSyntax>())
        {
            if (RoslynRuleHelpers.IsSuppressed(invocation, sourceLines))
            {
                continue;
            }

            if (invocation.Expression is MemberAccessExpressionSyntax member &&
                member.Name.Identifier.ValueText is "Create" or "HashData" or "HashDataAsync")
            {
                var targetType = member.Expression switch
                {
                    IdentifierNameSyntax id => id.Identifier.ValueText,
                    MemberAccessExpressionSyntax qualified => qualified.Name.Identifier.ValueText,
                    _ => null
                };

                if (targetType is not null && WeakStaticTypes.Contains(targetType))
                {
                    yield return BuildFinding(invocation, targetType, relativeFilePath, sourceLines);
                }
            }
        }

        foreach (var creation in root.DescendantNodes().OfType<ObjectCreationExpressionSyntax>())
        {
            if (RoslynRuleHelpers.IsSuppressed(creation, sourceLines))
            {
                continue;
            }

            var typeName = creation.Type.ToString().Split('.').Last();
            if (WeakLegacyConstructors.Contains(typeName))
            {
                yield return BuildFinding(creation, typeName, relativeFilePath, sourceLines);
            }
        }
    }

    private DetectedFinding BuildFinding(SyntaxNode node, string algorithm, string relativeFilePath, string[] sourceLines) => new(
        RuleId: RuleId,
        Title: $"Deprecated Cryptographic Algorithm ({algorithm})",
        Description: $"{algorithm} is cryptographically broken and vulnerable to collision or brute-force attacks.",
        Severity: FindingSeverity.High,
        Category: ScanCategory.StaticCodeAnalysis,
        Location: relativeFilePath,
        LineNumber: RoslynRuleHelpers.GetStartLine(node),
        RedactedSnippet: RoslynRuleHelpers.GetSnippet(node, sourceLines),
        Remediation: "Use SHA-256/SHA-512 for hashing, AES-256-GCM for authenticated encryption, and PBKDF2-SHA512 or Argon2id for passwords.",
        CweId: "CWE-327",
        OwaspCategory: "A02:2021 Cryptographic Failures");
}
