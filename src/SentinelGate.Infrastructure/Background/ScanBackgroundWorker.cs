using System.Threading.Channels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SentinelGate.Application.Interfaces;
using SentinelGate.Application.Services;
using SentinelGate.Domain.Enums;

namespace SentinelGate.Infrastructure.Background;

public sealed class ScanJobQueue : IScanJobQueue
{
    private readonly Channel<Guid> _channel = Channel.CreateBounded<Guid>(
        new BoundedChannelOptions(128)
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true,
            SingleWriter = false
        });

    public ValueTask EnqueueAsync(Guid scanId, CancellationToken cancellationToken = default) =>
        _channel.Writer.WriteAsync(scanId, cancellationToken);

    public ValueTask<Guid> DequeueAsync(CancellationToken cancellationToken = default) =>
        _channel.Reader.ReadAsync(cancellationToken);
}

public sealed class ScanBackgroundWorker(
    IScanJobQueue queue,
    IServiceScopeFactory scopeFactory,
    ILogger<ScanBackgroundWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        logger.LogInformation("SentinelGate background scan worker started.");

        while (!stoppingToken.IsCancellationRequested)
        {
            Guid scanId;
            try
            {
                scanId = await queue.DequeueAsync(stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            try
            {
                using var scope = scopeFactory.CreateScope();
                var repository = scope.ServiceProvider.GetRequiredService<IScanRepository>();
                var orchestrator = scope.ServiceProvider.GetRequiredService<ScanOrchestrator>();
                var auditLogger = scope.ServiceProvider.GetRequiredService<IAuditLogger>();

                var scan = await repository.GetScanWithFindingsAsync(scanId, stoppingToken);
                if (scan is null || scan.ProjectTarget is null)
                {
                    logger.LogWarning("Queued scan {ScanId} was not found.", scanId);
                    continue;
                }

                await orchestrator.ExecuteScanAsync(scan, scan.ProjectTarget, stoppingToken);
                await repository.ApplyTriageCarryOverAndSaveAsync(scan, scan.ProjectTarget, stoppingToken);

                await auditLogger.LogAsync(
                    actor: scan.TriggeredBy,
                    action: scan.Status == ScanStatus.Completed ? "SCAN_COMPLETED" : "SCAN_FAILED",
                    resource: $"Scan/{scan.Id}",
                    details: $"Project '{scan.ProjectTarget.Name}' finished with Grade {scan.SecurityGrade} ({scan.SecurityScore}/100), {scan.Findings.Count} finding(s).",
                    cancellationToken: stoppingToken);
            }
            catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
            {
                logger.LogError(ex, "Unhandled error while processing background scan {ScanId}", scanId);
            }
        }
    }
}
