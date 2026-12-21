using SentinelGate.Domain.Entities;
using SentinelGate.Domain.Enums;

namespace SentinelGate.Domain.Services;

public sealed record SecurityScoreResult(
    int Score,
    string Grade,
    int CriticalCount,
    int HighCount,
    int MediumCount,
    int LowCount,
    int InfoCount);

/// <summary>
/// Pure domain service calculating a bounded 0-100 posture score and letter grade
/// from active (non-mitigated, non-false-positive) security findings.
/// </summary>
public static class SecurityScoreCalculator
{
    private const int CriticalPenalty = 25;
    private const int HighPenalty = 12;
    private const int MediumPenalty = 5;
    private const int LowPenalty = 2;

    public static SecurityScoreResult Calculate(IEnumerable<SecurityFinding> findings)
    {
        ArgumentNullException.ThrowIfNull(findings);

        var active = findings.Where(f => f.IsActiveRisk).ToList();

        var critical = active.Count(f => f.Severity == FindingSeverity.Critical);
        var high = active.Count(f => f.Severity == FindingSeverity.High);
        var medium = active.Count(f => f.Severity == FindingSeverity.Medium);
        var low = active.Count(f => f.Severity == FindingSeverity.Low);
        var info = active.Count(f => f.Severity == FindingSeverity.Info);

        var totalPenalty =
            (critical * CriticalPenalty) +
            (high * HighPenalty) +
            (medium * MediumPenalty) +
            (low * LowPenalty);

        var score = Math.Clamp(100 - totalPenalty, 0, 100);

        // Cap grade if critical issues remain unresolved
        if (critical > 0 && score > 59)
        {
            score = 59;
        }
        else if (high > 0 && score > 79)
        {
            score = 79;
        }

        var grade = score switch
        {
            >= 95 => "A+",
            >= 90 => "A",
            >= 80 => "B",
            >= 70 => "C",
            >= 60 => "D",
            _ => "F"
        };

        return new SecurityScoreResult(score, grade, critical, high, medium, low, info);
    }
}
