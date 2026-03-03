using Grpc.Core;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Vezha.Domain.Interfaces;
using Vezha.Proto.V1;

namespace Vezha.LiveView.GrpcServices;

public class LiveViewGrpcService : Proto.V1.LiveView.LiveViewBase
{
    private readonly ISessionLeaseService _sessionLease;
    private readonly ILiveViewPublisher _liveViewPublisher;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<LiveViewGrpcService> _logger;

    public LiveViewGrpcService(
        ISessionLeaseService sessionLease,
        ILiveViewPublisher liveViewPublisher,
        IServiceScopeFactory scopeFactory,
        ILogger<LiveViewGrpcService> logger)
    {
        _sessionLease = sessionLease;
        _liveViewPublisher = liveViewPublisher;
        _scopeFactory = scopeFactory;
        _logger = logger;
    }

    public override async Task Subscribe(
        LiveViewRequest request,
        IServerStreamWriter<LiveViewResponse> responseStream,
        ServerCallContext context)
    {
        var serverId = Guid.Parse(request.ServerId);

        var owner = await _sessionLease.GetOwnerAsync(serverId, context.CancellationToken);
        var isOnline = owner is not null;

        var (actualIngestMode, ignoreReasons) = await ResolveIngestModeAsync(
            serverId, context.CancellationToken);

        // Send initial status
        var initialStatus = new LiveViewStatus
        {
            IngestMode = actualIngestMode,
            ServerOnline = isOnline,
            IngressInstanceId = owner ?? "",
            BufferStart = Timestamp.FromDateTime(DateTime.UtcNow.AddMinutes(-10)),
            BufferEnd = Timestamp.FromDateTime(DateTime.UtcNow)
        };
        initialStatus.IgnoreReasons.AddRange(ignoreReasons);
        await responseStream.WriteAsync(new LiveViewResponse { Status = initialStatus });

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(
            context.CancellationToken);

        // Background task: periodic status checks
        _ = Task.Run(async () =>
        {
            try
            {
                using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
                while (await timer.WaitForNextTickAsync(cts.Token))
                {
                    var currentOwner = await _sessionLease.GetOwnerAsync(
                        serverId, cts.Token);
                    var currentlyOnline = currentOwner is not null;

                    var (mode, reasons) = await ResolveIngestModeAsync(
                        serverId, cts.Token);

                    if (currentlyOnline != isOnline || mode != actualIngestMode)
                    {
                        isOnline = currentlyOnline;
                        actualIngestMode = mode;

                        var status = new LiveViewStatus
                        {
                            IngestMode = mode,
                            ServerOnline = isOnline,
                            IngressInstanceId = currentOwner ?? ""
                        };
                        status.IgnoreReasons.AddRange(reasons);
                        await responseStream.WriteAsync(
                            new LiveViewResponse { Status = status });
                    }
                }
            }
            catch (OperationCanceledException) { }
        }, cts.Token);

        // Main loop: stream telemetry samples (skip when IGNORE)
        try
        {
            await foreach (var sampleBytes in
                _liveViewPublisher.SubscribeAsync(serverId, cts.Token))
            {
                if (actualIngestMode == IngestMode.Ignore) continue;

                var sample = TelemetrySample.Parser.ParseFrom(sampleBytes);
                await responseStream.WriteAsync(
                    new LiveViewResponse { Telemetry = sample });
            }
        }
        catch (OperationCanceledException) { }
        finally
        {
            cts.Cancel();
        }
    }

    private async Task<(IngestMode Mode, List<IgnoreReason> Reasons)>
        ResolveIngestModeAsync(Guid serverId, CancellationToken ct)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<IBusinessDbContext>();

        var server = await db.Servers
            .Include(s => s.Cluster).ThenInclude(c => c.Owner).ThenInclude(u => u.Customer)
            .FirstOrDefaultAsync(s => s.Id == serverId, ct);

        if (server is null)
            return (IngestMode.Active, new List<IgnoreReason>());

        var mode = IngestMode.Active;
        var reasons = new List<IgnoreReason>();

        var customer = server.Cluster.Owner.Customer;
        if (customer.LicenseExpiresAt.HasValue
            && customer.LicenseExpiresAt.Value < DateTime.UtcNow)
        {
            mode = IngestMode.Ignore;
            reasons.Add(IgnoreReason.LicenseExpired);
        }

        if (server.PlatformPaused || customer.PlatformPaused)
        {
            mode = IngestMode.Ignore;
            reasons.Add(IgnoreReason.PlatformPaused);
        }

        return (mode, reasons);
    }
}
