using System.Text.Json;
using SentinelGate.Domain.Entities;
using SentinelGate.Domain.Enums;

namespace SentinelGate.Application.Services;

/// <summary>
/// Exports scan findings in SARIF 2.1.0 format, directly compatible with
/// GitHub Code Scanning, Azure DevOps, and VS Code SARIF Viewer.
/// </summary>
public static class SarifReportExporter
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true
    };

    public static string Export(SecurityScan scan, string projectName)
    {
        var distinctRules = scan.Findings
            .GroupBy(f => f.RuleId)
            .Select(g => g.First())
            .Select(f => new
            {
                id = f.RuleId,
                name = f.Title,
                shortDescription = new { text = f.Title },
                fullDescription = new { text = f.Description },
                help = new { text = f.Remediation },
                properties = new
                {
                    tags = new[] { f.Category.ToString(), f.CweId ?? "CWE-Unknown", f.OwaspCategory ?? "OWASP" }
                }
            })
            .ToArray();

        var results = scan.Findings.Select(f => new
        {
            ruleId = f.RuleId,
            level = MapSeverityToSarifLevel(f.Severity),
            message = new
            {
                text = $"{f.Title}: {f.Description} Remediation: {f.Remediation}"
            },
            locations = new[]
            {
                new
                {
                    physicalLocation = new
                    {
                        artifactLocation = new { uri = f.Location },
                        region = new { startLine = Math.Max(1, f.LineNumber ?? 1) }
                    }
                }
            },
            partialFingerprints = new Dictionary<string, string>
            {
                ["sentinelGateFingerprint/v1"] = f.Fingerprint
            },
            properties = new
            {
                severity = f.Severity.ToString(),
                status = f.Status.ToString(),
                cwe = f.CweId,
                owasp = f.OwaspCategory,
                cve = f.CveId
            }
        }).ToArray();

        var sarifDocument = new
        {
            version = "2.1.0",
            @schema = "https://json.schemastore.org/sarif-2.1.0.json",
            runs = new[]
            {
                new
                {
                    tool = new
                    {
                        driver = new
                        {
                            name = "SentinelGate",
                            version = "1.0.0",
                            informationUri = "https://github.com/HitchItIs/SentinelGate",
                            rules = distinctRules
                        }
                    },
                    invocations = new[]
                    {
                        new
                        {
                            executionSuccessful = scan.Status == ScanStatus.Completed,
                            endTimeUtc = (scan.CompletedAtUtc ?? DateTimeOffset.UtcNow).UtcDateTime.ToString("O")
                        }
                    },
                    properties = new
                    {
                        projectName,
                        securityScore = scan.SecurityScore,
                        securityGrade = scan.SecurityGrade
                    },
                    results
                }
            }
        };

        return JsonSerializer.Serialize(sarifDocument, SerializerOptions);
    }

    private static string MapSeverityToSarifLevel(FindingSeverity severity) => severity switch
    {
        FindingSeverity.Critical or FindingSeverity.High => "error",
        FindingSeverity.Medium => "warning",
        _ => "note"
    };
}
