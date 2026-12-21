using FluentAssertions;
using SentinelGate.Application.Services;
using SentinelGate.Domain.Services;
using SentinelGate.Engines.Roslyn;
using SentinelGate.Infrastructure.Data;

namespace SentinelGate.UnitTests;

/// <summary>
/// Enforces Clean Architecture dependency direction in CI.
/// Any accidental upward or cross-layer reference breaks the build immediately.
/// </summary>
public sealed class ArchitectureBoundaryTests
{
    [Fact]
    public void DomainLayer_HasZeroFrameworkOrSiblingProjectDependencies()
    {
        var referenced = typeof(SecurityScoreCalculator).Assembly
            .GetReferencedAssemblies()
            .Select(a => a.Name ?? string.Empty)
            .ToList();

        referenced.Should().NotContain(n => n.StartsWith("SentinelGate.", StringComparison.Ordinal));
        referenced.Should().NotContain(n => n.StartsWith("Microsoft.EntityFrameworkCore", StringComparison.Ordinal));
        referenced.Should().NotContain(n => n.StartsWith("Microsoft.AspNetCore", StringComparison.Ordinal));
        referenced.Should().NotContain(n => n.StartsWith("Microsoft.CodeAnalysis", StringComparison.Ordinal));
    }

    [Fact]
    public void ApplicationLayer_DependsOnlyOnDomain_NeverOnEnginesInfrastructureOrWeb()
    {
        var referenced = typeof(ScanOrchestrator).Assembly
            .GetReferencedAssemblies()
            .Select(a => a.Name ?? string.Empty)
            .ToList();

        referenced.Should().Contain("SentinelGate.Domain");
        referenced.Should().NotContain("SentinelGate.Engines");
        referenced.Should().NotContain("SentinelGate.Infrastructure");
        referenced.Should().NotContain("SentinelGate.Web");
        referenced.Should().NotContain("SentinelGate.Cli");
        referenced.Should().NotContain(n => n.StartsWith("Microsoft.EntityFrameworkCore", StringComparison.Ordinal));
        referenced.Should().NotContain(n => n.StartsWith("Microsoft.CodeAnalysis", StringComparison.Ordinal));
    }

    [Fact]
    public void EnginesLayer_NeverDependsOnInfrastructureOrPresentation()
    {
        var referenced = typeof(RoslynCSharpSastScanner).Assembly
            .GetReferencedAssemblies()
            .Select(a => a.Name ?? string.Empty)
            .ToList();

        referenced.Should().Contain("SentinelGate.Application");
        referenced.Should().NotContain("SentinelGate.Infrastructure");
        referenced.Should().NotContain("SentinelGate.Web");
        referenced.Should().NotContain("SentinelGate.Cli");
        referenced.Should().NotContain(n => n.StartsWith("Microsoft.EntityFrameworkCore", StringComparison.Ordinal));
    }

    [Fact]
    public void InfrastructureLayer_NeverDependsOnEnginesOrPresentation()
    {
        var referenced = typeof(SentinelGateDbContext).Assembly
            .GetReferencedAssemblies()
            .Select(a => a.Name ?? string.Empty)
            .ToList();

        referenced.Should().Contain("SentinelGate.Application");
        referenced.Should().NotContain("SentinelGate.Engines");
        referenced.Should().NotContain("SentinelGate.Web");
        referenced.Should().NotContain("SentinelGate.Cli");
    }
}
