using FluentAssertions;
using SentinelGate.Domain.Entities;
using SentinelGate.Domain.Enums;
using SentinelGate.Domain.Services;

namespace SentinelGate.UnitTests;

public sealed class SecurityScoreCalculatorTests
{
    [Fact]
    public void Calculate_WithNoFindings_ReturnsPerfectScoreAndAPlus()
    {
        var result = SecurityScoreCalculator.Calculate([]);

        result.Score.Should().Be(100);
        result.Grade.Should().Be("A+");
        result.CriticalCount.Should().Be(0);
    }

    [Fact]
    public void Calculate_WithOneCriticalFinding_CapsScoreAt59AndGradeF()
    {
        var findings = new[]
        {
            new SecurityFinding { Severity = FindingSeverity.Critical, Status = FindingStatus.Open }
        };

        var result = SecurityScoreCalculator.Calculate(findings);

        result.Score.Should().Be(59);
        result.Grade.Should().Be("F");
        result.CriticalCount.Should().Be(1);
    }

    [Fact]
    public void Calculate_IgnoresMitigatedAndFalsePositiveFindings()
    {
        var findings = new[]
        {
            new SecurityFinding { Severity = FindingSeverity.Critical, Status = FindingStatus.Mitigated },
            new SecurityFinding { Severity = FindingSeverity.High, Status = FindingStatus.FalsePositive },
            new SecurityFinding { Severity = FindingSeverity.Low, Status = FindingStatus.Open }
        };

        var result = SecurityScoreCalculator.Calculate(findings);

        result.Score.Should().Be(98);
        result.Grade.Should().Be("A+");
        result.CriticalCount.Should().Be(0);
        result.HighCount.Should().Be(0);
        result.LowCount.Should().Be(1);
    }
}
