using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SentinelGate.Application.DTOs;
using SentinelGate.Domain.Enums;

namespace SentinelGate.Engines.Roslyn.Rules;

/// <summary>
/// SG-SAST-002 (CWE-295): Detects disabled TLS/SSL certificate validation in HttpClientHandler.
/// </summary>
public sealed class TlsCertificateBypassRule : IRoslynSecurityRule
{
    public string RuleId => "SG-SAST-002";

    public IEnumerable<DetectedFinding> Evaluate(SyntaxNode root, string relativeFilePath, string[] sourceLines)
    {
        foreach (var member in root.DescendantNodes().OfType<IdentifierNameSyntax>())
        {
            if (member.Identifier.ValueText == "DangerousAcceptAnyServerCertificateValidator" &&
                !RoslynRuleHelpers.IsSuppressed(member, sourceLines))
            {
                yield return BuildFinding(member, relativeFilePath, sourceLines);
            }
        }

        foreach (var assignment in root.DescendantNodes().OfType<AssignmentExpressionSyntax>())
        {
            if (RoslynRuleHelpers.IsSuppressed(assignment, sourceLines))
            {
                continue;
            }

            var leftName = assignment.Left switch
            {
                IdentifierNameSyntax id => id.Identifier.ValueText,
                MemberAccessExpressionSyntax ma => ma.Name.Identifier.ValueText,
                _ => null
            };

            if (leftName != "ServerCertificateCustomValidationCallback")
            {
                continue;
            }

            if (assignment.Right is LambdaExpressionSyntax lambda && AlwaysReturnsTrue(lambda))
            {
                yield return BuildFinding(assignment, relativeFilePath, sourceLines);
            }
        }
    }

    private static bool AlwaysReturnsTrue(LambdaExpressionSyntax lambda)
    {
        if (lambda.ExpressionBody is LiteralExpressionSyntax lit && lit.IsKind(SyntaxKind.TrueLiteralExpression))
        {
            return true;
        }

        if (lambda.Block is not null)
        {
            var returns = lambda.Block.DescendantNodes().OfType<ReturnStatementSyntax>().ToList();
            return returns.Count == 1 &&
                   returns[0].Expression is LiteralExpressionSyntax retLit &&
                   retLit.IsKind(SyntaxKind.TrueLiteralExpression);
        }

        return false;
    }

    private DetectedFinding BuildFinding(SyntaxNode node, string relativeFilePath, string[] sourceLines) => new(
        RuleId: RuleId,
        Title: "TLS Certificate Validation Bypassed",
        Description: "Unconditionally trusting arbitrary TLS certificates exposes outbound HTTP connections to man-in-the-middle attacks.",
        Severity: FindingSeverity.High,
        Category: ScanCategory.StaticCodeAnalysis,
        Location: relativeFilePath,
        LineNumber: RoslynRuleHelpers.GetStartLine(node),
        RedactedSnippet: RoslynRuleHelpers.GetSnippet(node, sourceLines),
        Remediation: "Remove ServerCertificateCustomValidationCallback overrides and trust only properly issued CA certificates.",
        CweId: "CWE-295",
        OwaspCategory: "A07:2021 Identification and Authentication Failures");
}
