# ADR-002: Roslyn `CSharpSyntaxTree` AST Analysis with Modular `IRoslynSecurityRule`

- **Status:** Accepted
- **Date:** 2026-12-21

## Context
Regex-based C# static analysis breaks on multi-line statements and produces noisy false positives when security keywords appear inside comments or documentation strings. Conversely, full Roslyn `MSBuildWorkspace` semantic compilation requires restoring every scanned repository's SDK and NuGet dependencies.

## Decision
We parse each `.cs` file once via `CSharpSyntaxTree.ParseText()` and evaluate an injected collection of modular `IRoslynSecurityRule` classes (one focused class per OWASP rule, inspecting exact syntax nodes such as `InvocationExpressionSyntax`, `InterpolatedStringExpressionSyntax`, and `ObjectCreationExpressionSyntax`).

## Consequences
- **Positive:** Eliminates comment/string false positives, handles multi-line C# formatting accurately, runs in milliseconds on arbitrary source folders without MSBuild restore, and adheres to the Open/Closed Principle.
- **Trade-off:** Does not perform cross-file data-flow/taint tracking (documented as a future semantic-analysis extension).
