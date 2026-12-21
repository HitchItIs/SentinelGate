using Microsoft.AspNetCore.SignalR;
using SentinelGate.Application.DTOs;
using SentinelGate.Application.Interfaces;

namespace SentinelGate.Web.Hubs;

public sealed class ScanProgressHub : Hub
{
}

public sealed class ScanEventBroadcaster
{
    public event Action<ScanProgressUpdate>? OnProgress;

    public void Publish(ScanProgressUpdate update) => OnProgress?.Invoke(update);
}

public sealed class SignalRScanNotifier(
    IHubContext<ScanProgressHub> hubContext,
    ScanEventBroadcaster broadcaster) : IScanNotificationService
{
    public async Task NotifyProgressAsync(ScanProgressUpdate update, CancellationToken cancellationToken = default)
    {
        broadcaster.Publish(update);
        await hubContext.Clients.All.SendAsync("ScanProgress", update, cancellationToken);
    }
}
