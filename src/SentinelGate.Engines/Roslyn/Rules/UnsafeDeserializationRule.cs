using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SentinelGate.Application.DTOs;
using SentinelGate.Domain.Enums;

namespace SentinelGate.Engines.Roslyn.Rules;

/// <summary>
/// SG-SAST-006 (CWE-502): Detects unsafe deserializers (BinaryFormatter, TypeNameHandling.All/Auto/Objects/Arrays).
/// </summary>
public sealed class UnsafeDeserializationRule : IRoslynSecurityRule
{
    public string RuleId => "SG-SAST-006";

    private static readonly HashSet<string> DangerousTypeNameModes = new(StringComparer.Ordinal)
    {
        "All", "Auto", "Objects", "Arrays"
    };

    public IEnumerable<DetectedFinding> Evaluate(SyntaxNode root, string relativeFilePath, string[] sourceLines)
    {
        foreach (var creation in root.DescendantNodes().OfType<ObjectCreationExpressionSyntax>())
        {
            if (RoslynRuleHelpers.IsSuppressed(creation, sourceLines))
            {
                continue;
            }

            if (creation.Type.ToString().Split('.').Last() == "BinaryFormatter")
            {
                yield return BuildFinding(creation, "BinaryFormatter", relativeFilePath, sourceLines);
            }
        }

        foreach (var member in root.DescendantNodes().OfType<MemberAccessExpressionSyntax>())
        {
            if (RoslynRuleHelpers.IsSuppressed(member, sourceLines))
            {
                continue;
            }

            if (member.Expression.ToString().EndsWith("TypeNameHandling", StringComparison.Ordinal) &&
                DangerousTypeNameModes.Contains(member.Name.Identifier.ValueText))
            {
                yield return BuildFinding(member, $"TypeNameHandling.{member.Name.Identifier.ValueText}", relativeFilePath, sourceLines);
            }
        }
    }

    private DetectedFinding BuildFinding(SyntaxNode node, string detail, string relativeFilePath, string[] sourceLines) => new(
        RuleId: RuleId,
        Title: $"Unsafe Deserialization ({detail})",
        Description: "Untrusted polymorphic or binary deserialization can trigger gadget chains resulting in Remote Code Execution (RCE).",
        Severity: FindingSeverity.Critical,
        Category: ScanCategory.StaticCodeAnalysis,
        Location: relativeFilePath,
        LineNumber: RoslynRuleHelpers.GetStartLine(node),
        RedactedSnippet: RoslynRuleHelpers.GetSnippet(node, sourceLines),
        Remediation: "Use System.Text.Json with explicit, non-polymorphic DTO types and set TypeNameHandling = TypeNameHandling.None.",
        CweId: "CWE-502",
        OwaspCategory: "A08:2021 Software and Data Integrity Failures");
}
