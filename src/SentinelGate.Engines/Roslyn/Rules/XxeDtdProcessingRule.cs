using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SentinelGate.Application.DTOs;
using SentinelGate.Domain.Enums;

namespace SentinelGate.Engines.Roslyn.Rules;

/// <summary>
/// SG-SAST-007 (CWE-611): Detects XML External Entity (XXE) processing enabled via DtdProcessing.Parse.
/// </summary>
public sealed class XxeDtdProcessingRule : IRoslynSecurityRule
{
    public string RuleId => "SG-SAST-007";

    public IEnumerable<DetectedFinding> Evaluate(SyntaxNode root, string relativeFilePath, string[] sourceLines)
    {
        foreach (var member in root.DescendantNodes().OfType<MemberAccessExpressionSyntax>())
        {
            if (RoslynRuleHelpers.IsSuppressed(member, sourceLines))
            {
                continue;
            }

            if (member.Expression.ToString().EndsWith("DtdProcessing", StringComparison.Ordinal) &&
                member.Name.Identifier.ValueText == "Parse")
            {
                yield return new DetectedFinding(
                    RuleId: RuleId,
                    Title: "XML External Entity (XXE) Processing Enabled",
                    Description: "Setting DtdProcessing.Parse allows DTD entity expansion, exposing the host to XXE file disclosure and Billion Laughs DoS.",
                    Severity: FindingSeverity.High,
                    Category: ScanCategory.StaticCodeAnalysis,
                    Location: relativeFilePath,
                    LineNumber: RoslynRuleHelpers.GetStartLine(member),
                    RedactedSnippet: RoslynRuleHelpers.GetSnippet(member, sourceLines),
                    Remediation: "Configure XmlReaderSettings with DtdProcessing = DtdProcessing.Prohibit and XmlResolver = null.",
                    CweId: "CWE-611",
                    OwaspCategory: "A05:2021 Security Misconfiguration");
            }
        }
    }
}
