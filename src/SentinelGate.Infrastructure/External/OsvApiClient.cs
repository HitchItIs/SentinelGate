using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using SentinelGate.Application.DTOs;
using SentinelGate.Application.Interfaces;
using SentinelGate.Domain.Enums;

namespace SentinelGate.Infrastructure.External;

/// <summary>
/// Live vulnerability intelligence client backed by Google's Open Source Vulnerabilities (OSV.dev) batch API.
/// </summary>
public sealed class OsvApiClient(HttpClient httpClient, ILogger<OsvApiClient> logger) : IOsvVulnerabilityClient
{
    private const string BatchEndpoint = "https://api.osv.dev/v1/querybatch";

    public async Task<IReadOnlyDictionary<PackageDependency, IReadOnlyList<OsvVulnerability>>> QueryVulnerabilitiesAsync(
        IReadOnlyList<PackageDependency> dependencies,
        CancellationToken cancellationToken = default)
    {
        var resultMap = new Dictionary<PackageDependency, IReadOnlyList<OsvVulnerability>>();
        if (dependencies.Count == 0)
        {
            return resultMap;
        }

        var payload = new
        {
            queries = dependencies.Select(d => new
            {
                version = d.Version,
                package = new
                {
                    name = d.Name,
                    ecosystem = d.Ecosystem
                }
            }).ToArray()
        };

        try
        {
            using var response = await httpClient.PostAsJsonAsync(BatchEndpoint, payload, cancellationToken);
            if (!response.IsSuccessStatusCode)
            {
                logger.LogWarning("OSV.dev returned status {StatusCode}; falling back to offline catalog.", response.StatusCode);
                return resultMap;
            }

            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
            using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken);

            if (!doc.RootElement.TryGetProperty("results", out var resultsElement) ||
                resultsElement.ValueKind != JsonValueKind.Array)
            {
                return resultMap;
            }

            var index = 0;
            foreach (var entry in resultsElement.EnumerateArray())
            {
                if (index >= dependencies.Count)
                {
                    break;
                }

                var dep = dependencies[index++];
                if (!entry.TryGetProperty("vulns", out var vulnsElement) ||
                    vulnsElement.ValueKind != JsonValueKind.Array)
                {
                    continue;
                }

                var list = new List<OsvVulnerability>();
                foreach (var vuln in vulnsElement.EnumerateArray())
                {
                    var id = vuln.TryGetProperty("id", out var idProp) ? idProp.GetString() ?? "OSV-UNKNOWN" : "OSV-UNKNOWN";
                    var summary = vuln.TryGetProperty("summary", out var sumProp)
                        ? sumProp.GetString() ?? $"Known vulnerability {id} reported by OSV.dev."
                        : $"Known vulnerability {id} reported by OSV.dev.";

                    list.Add(new OsvVulnerability(
                        Id: id,
                        Summary: summary,
                        Severity: FindingSeverity.High,
                        FixedVersion: null,
                        ReferenceUrl: $"https://osv.dev/vulnerability/{id}"));
                }

                if (list.Count > 0)
                {
                    resultMap[dep] = list;
                }
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            logger.LogInformation("OSV.dev live lookup unavailable ({Message}); offline advisory catalog active.", ex.Message);
        }

        return resultMap;
    }
}
