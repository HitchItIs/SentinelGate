using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SentinelGate.Application.DTOs;
using SentinelGate.Domain.Enums;

namespace SentinelGate.Engines.Roslyn.Rules;

/// <summary>
/// SG-SAST-005 (CWE-78): Detects OS command injection via shell invocation with dynamic arguments.
/// </summary>
public sealed class CommandInjectionRule : IRoslynSecurityRule
{
    public string RuleId => "SG-SAST-005";

    private static readonly HashSet<string> ShellBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "bash", "sh", "/bin/sh", "/bin/bash"
    };

    public IEnumerable<DetectedFinding> Evaluate(SyntaxNode root, string relativeFilePath, string[] sourceLines)
    {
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

            if (leftName == "Arguments" && IsDynamicShellArgument(assignment.Right))
            {
                yield return BuildFinding(assignment, relativeFilePath, sourceLines);
            }
        }

        foreach (var invocation in root.DescendantNodes().OfType<InvocationExpressionSyntax>())
        {
            if (RoslynRuleHelpers.IsSuppressed(invocation, sourceLines))
            {
                continue;
            }

            if (invocation.Expression is MemberAccessExpressionSyntax
                {
                    Expression: IdentifierNameSyntax { Identifier.ValueText: "Process" },
                    Name.Identifier.ValueText: "Start"
                })
            {
                var args = invocation.ArgumentList.Arguments;
                if (args.Count >= 2 &&
                    args[0].Expression is LiteralExpressionSyntax lit &&
                    ShellBinaries.Contains(lit.Token.ValueText) &&
                    IsDynamicExpression(args[1].Expression))
                {
                    yield return BuildFinding(invocation, relativeFilePath, sourceLines);
                }
            }
        }
    }

    private static bool IsDynamicShellArgument(ExpressionSyntax expr)
    {
        if (!IsDynamicExpression(expr))
        {
            return false;
        }

        var text = expr.ToString();
        return text.Contains("/c", StringComparison.OrdinalIgnoreCase) ||
               text.Contains("-c", StringComparison.OrdinalIgnoreCase) ||
               text.Contains("-Command", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsDynamicExpression(ExpressionSyntax expr) => expr switch
    {
        InterpolatedStringExpressionSyntax interpolated => interpolated.Contents.OfType<InterpolationSyntax>().Any(),
        BinaryExpressionSyntax binary when binary.IsKind(SyntaxKind.AddExpression) => true,
        _ => false
    };

    private DetectedFinding BuildFinding(SyntaxNode node, string relativeFilePath, string[] sourceLines) => new(
        RuleId: RuleId,
        Title: "Potential OS Command Injection via Dynamic Shell Arguments",
        Description: "Passing interpolated or concatenated input into a shell command enables arbitrary command execution.",
        Severity: FindingSeverity.Critical,
        Category: ScanCategory.StaticCodeAnalysis,
        Location: relativeFilePath,
        LineNumber: RoslynRuleHelpers.GetStartLine(node),
        RedactedSnippet: RoslynRuleHelpers.GetSnippet(node, sourceLines),
        Remediation: "Avoid invoking system shells; invoke the target executable directly and populate ProcessStartInfo.ArgumentList with strictly validated values.",
        CweId: "CWE-78",
        OwaspCategory: "A03:2021 Injection");
}
