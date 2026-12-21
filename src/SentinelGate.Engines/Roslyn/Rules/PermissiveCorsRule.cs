using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SentinelGate.Application.DTOs;
using SentinelGate.Domain.Enums;

namespace SentinelGate.Engines.Roslyn.Rules;

/// <summary>
/// SG-SAST-008 (CWE-942): Detects wildcard CORS configuration via AllowAnyOrigin().
/// </summary>
public sealed class PermissiveCorsRule : IRoslynSecurityRule
{
    public string RuleId => "SG-SAST-008";

    public IEnumerable<DetectedFinding> Evaluate(SyntaxNode root, string relativeFilePath, string[] sourceLines)
    {
        foreach (var invocation in root.DescendantNodes().OfType<InvocationExpressionSyntax>())
        {
            if (RoslynRuleHelpers.IsSuppressed(invocation, sourceLines))
            {
                continue;
            }

            if (invocation.Expression is MemberAccessExpressionSyntax { Name.Identifier.ValueText: "AllowAnyOrigin" })
            {
                yield return new DetectedFinding(
                    RuleId: RuleId,
                    Title: "Overly Permissive CORS Policy (AllowAnyOrigin)",
                    Description: "Allowing any origin permits arbitrary third-party websites to invoke API endpoints cross-origin.",
                    Severity: FindingSeverity.Medium,
                    Category: ScanCategory.StaticCodeAnalysis,
                    Location: relativeFilePath,
                    LineNumber: RoslynRuleHelpers.GetStartLine(invocation),
                    RedactedSnippet: RoslynRuleHelpers.GetSnippet(invocation, sourceLines),
                    Remediation: "Replace AllowAnyOrigin() with WithOrigins(\"https://trusted-app.example\") and restrict allowed methods/headers.",
                    CweId: "CWE-942",
                    OwaspCategory: "A05:2021 Security Misconfiguration");
            }
        }
    }
}
