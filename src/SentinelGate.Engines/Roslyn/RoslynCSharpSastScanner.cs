using Microsoft.CodeAnalysis.CSharp;
using SentinelGate.Application.DTOs;
using SentinelGate.Application.Interfaces;
using SentinelGate.Domain.Enums;
using SentinelGate.Engines.Scanners;

namespace SentinelGate.Engines.Roslyn;

/// <summary>
/// Roslyn SyntaxTree-based Static Application Security Testing (SAST) scanner.
/// Parses each C# file once into an AST and evaluates all modular IRoslynSecurityRule analyzers,
/// eliminating regex false positives from comments, documentation, and multi-line formatting.
/// </summary>
public sealed class RoslynCSharpSastScanner(IEnumerable<IRoslynSecurityRule> rules) : ISecurityScanner
{
    private readonly IReadOnlyList<IRoslynSecurityRule> _rules = rules.ToList();

    public string Name => "Roslyn C# SyntaxTree SAST Engine";

    public bool Supports(TargetType targetType) =>
        targetType is TargetType.LocalDirectory or TargetType.DemoVulnerableLab or TargetType.GitRepository;

    public async Task<ScannerExecutionResult> ScanAsync(
        ScanRequestContext context,
        CancellationToken cancellationToken = default)
    {
        if (!Directory.Exists(context.TargetLocation))
        {
            return new ScannerExecutionResult(Name, 0, _rules.Count, []);
        }

        var files = SecretDetectionScanner.EnumerateScannableFiles(context.TargetLocation, ".cs").ToList();
        var findings = new List<DetectedFinding>();

        foreach (var file in files)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var sourceCode = await File.ReadAllTextAsync(file, cancellationToken);
            var lines = sourceCode.Replace("\r\n", "\n").Split('\n');

            if (lines.Length > 0 && lines[0].Contains("sentinel-ignore-file", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var relativePath = Path.GetRelativePath(context.TargetLocation, file).Replace('\\', '/');
            var syntaxTree = CSharpSyntaxTree.ParseText(sourceCode, path: relativePath, cancellationToken: cancellationToken);
            var root = await syntaxTree.GetRootAsync(cancellationToken);

            foreach (var rule in _rules)
            {
                findings.AddRange(rule.Evaluate(root, relativePath, lines));
            }
        }

        return new ScannerExecutionResult(Name, files.Count, _rules.Count, findings);
    }
}
