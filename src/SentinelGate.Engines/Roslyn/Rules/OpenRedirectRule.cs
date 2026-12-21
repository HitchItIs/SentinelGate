using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SentinelGate.Application.DTOs;
using SentinelGate.Domain.Enums;

namespace SentinelGate.Engines.Roslyn.Rules;

/// <summary>
/// SG-SAST-009 (CWE-601): Detects unvalidated open redirects using Redirect(returnUrl).
/// </summary>
public sealed class OpenRedirectRule : IRoslynSecurityRule
{
    public string RuleId => "SG-SAST-009";

    private static readonly string[] RedirectParamKeywords = ["returnurl", "redirecturl", "nexturl", "targeturl"];

    public IEnumerable<DetectedFinding> Evaluate(SyntaxNode root, string relativeFilePath, string[] sourceLines)
    {
        foreach (var invocation in root.DescendantNodes().OfType<InvocationExpressionSyntax>())
        {
            if (RoslynRuleHelpers.IsSuppressed(invocation, sourceLines))
            {
                continue;
            }

            var methodName = invocation.Expression switch
            {
                IdentifierNameSyntax id => id.Identifier.ValueText,
                MemberAccessExpressionSyntax ma => ma.Name.Identifier.ValueText,
                _ => null
            };

            if (methodName != "Redirect")
            {
                continue;
            }

            var argText = invocation.ArgumentList.Arguments.FirstOrDefault()?.Expression.ToString() ?? string.Empty;
            if (RedirectParamKeywords.Any(k => argText.Contains(k, StringComparison.OrdinalIgnoreCase)))
            {
                yield return new DetectedFinding(
                    RuleId: RuleId,
                    Title: "Potential Open Redirect Vulnerability",
                    Description: "Redirecting to an unvalidated user-controlled URL parameter enables phishing redirects.",
                    Severity: FindingSeverity.Medium,
                    Category: ScanCategory.StaticCodeAnalysis,
                    Location: relativeFilePath,
                    LineNumber: RoslynRuleHelpers.GetStartLine(invocation),
                    RedactedSnippet: RoslynRuleHelpers.GetSnippet(invocation, sourceLines),
                    Remediation: "Use LocalRedirect(returnUrl) or validate the destination with Url.IsLocalUrl(returnUrl) before redirecting.",
                    CweId: "CWE-601",
                    OwaspCategory: "A01:2021 Broken Access Control");
            }
        }
    }
}
