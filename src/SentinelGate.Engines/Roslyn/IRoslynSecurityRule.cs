using Microsoft.CodeAnalysis;
using SentinelGate.Application.DTOs;

namespace SentinelGate.Engines.Roslyn;

/// <summary>
/// Strategy contract for modular Roslyn C# SyntaxTree security rules (Open/Closed Principle).
/// Each OWASP rule inspects a parsed SyntaxNode once without needing MSBuild restoration.
/// </summary>
public interface IRoslynSecurityRule
{
    string RuleId { get; }
    IEnumerable<DetectedFinding> Evaluate(SyntaxNode root, string relativeFilePath, string[] sourceLines);
}

internal static class RoslynRuleHelpers
{
    public static int GetStartLine(SyntaxNode node) =>
        node.GetLocation().GetLineSpan().StartLinePosition.Line + 1;

    public static bool IsSuppressed(SyntaxNode node, string[] sourceLines)
    {
        var line = GetStartLine(node);
        if (line < 1 || line > sourceLines.Length)
        {
            return false;
        }

        return sourceLines[line - 1].Contains("sentinel-ignore", StringComparison.OrdinalIgnoreCase);
    }

    public static string GetSnippet(SyntaxNode node, string[] sourceLines)
    {
        var line = GetStartLine(node);
        var raw = (line >= 1 && line <= sourceLines.Length)
            ? sourceLines[line - 1].Trim()
            : node.ToString().Trim();

        raw = raw.Replace('\r', ' ').Replace('\n', ' ');
        return raw.Length > 180 ? raw[..180] + "..." : raw;
    }
}
