using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SentinelGate.Application.DTOs;
using SentinelGate.Domain.Enums;

namespace SentinelGate.Engines.Roslyn.Rules;

/// <summary>
/// SG-SAST-001 (CWE-89): Detects SQL injection via interpolated or concatenated strings
/// passed to EF Core raw SQL APIs or ADO.NET SqlCommand / CommandText.
/// </summary>
public sealed class SqlInjectionRule : IRoslynSecurityRule
{
    public string RuleId => "SG-SAST-001";

    private static readonly HashSet<string> UnsafeRawSqlMethods = new(StringComparer.Ordinal)
    {
        "FromSqlRaw", "ExecuteSqlRaw", "ExecuteSqlRawAsync", "SqlQueryRaw"
    };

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
                MemberAccessExpressionSyntax member => member.Name.Identifier.ValueText,
                IdentifierNameSyntax identifier => identifier.Identifier.ValueText,
                _ => null
            };

            if (methodName is null || !UnsafeRawSqlMethods.Contains(methodName))
            {
                continue;
            }

            var firstArg = invocation.ArgumentList.Arguments.FirstOrDefault()?.Expression;
            if (firstArg is not null && IsDynamicStringExpression(firstArg))
            {
                yield return BuildFinding(invocation, relativeFilePath, sourceLines);
            }
        }

        foreach (var creation in root.DescendantNodes().OfType<ObjectCreationExpressionSyntax>())
        {
            if (RoslynRuleHelpers.IsSuppressed(creation, sourceLines))
            {
                continue;
            }

            if (!creation.Type.ToString().EndsWith("SqlCommand", StringComparison.Ordinal))
            {
                continue;
            }

            var firstArg = creation.ArgumentList?.Arguments.FirstOrDefault()?.Expression;
            if (firstArg is not null && IsDynamicStringExpression(firstArg))
            {
                yield return BuildFinding(creation, relativeFilePath, sourceLines);
            }
        }

        foreach (var assignment in root.DescendantNodes().OfType<AssignmentExpressionSyntax>())
        {
            if (RoslynRuleHelpers.IsSuppressed(assignment, sourceLines))
            {
                continue;
            }

            if (assignment.Left is MemberAccessExpressionSyntax { Name.Identifier.ValueText: "CommandText" } &&
                IsDynamicStringExpression(assignment.Right))
            {
                yield return BuildFinding(assignment, relativeFilePath, sourceLines);
            }
        }
    }

    private static bool IsDynamicStringExpression(ExpressionSyntax expr) => expr switch
    {
        InterpolatedStringExpressionSyntax interpolated =>
            interpolated.Contents.OfType<InterpolationSyntax>().Any(),
        BinaryExpressionSyntax binary when binary.IsKind(SyntaxKind.AddExpression) => true,
        InvocationExpressionSyntax { Expression: MemberAccessExpressionSyntax { Name.Identifier.ValueText: "Format" or "Concat" } } => true,
        _ => false
    };

    private DetectedFinding BuildFinding(SyntaxNode node, string relativeFilePath, string[] sourceLines) => new(
        RuleId: RuleId,
        Title: "SQL Injection via Dynamic String Interpolation / Concatenation",
        Description: "Roslyn AST analysis detected a dynamically constructed SQL string passed into a raw SQL execution API.",
        Severity: FindingSeverity.Critical,
        Category: ScanCategory.StaticCodeAnalysis,
        Location: relativeFilePath,
        LineNumber: RoslynRuleHelpers.GetStartLine(node),
        RedactedSnippet: RoslynRuleHelpers.GetSnippet(node, sourceLines),
        Remediation: "Use parameterized queries (FromSqlInterpolated, ExecuteSqlInterpolated, SqlParameter, or LINQ) instead of string interpolation or concatenation.",
        CweId: "CWE-89",
        OwaspCategory: "A03:2021 Injection");
}
