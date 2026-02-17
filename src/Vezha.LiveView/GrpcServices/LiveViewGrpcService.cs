using Grpc.Core;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using Vezha.Domain.Interfaces;
using Vezha.Proto.V1;

namespace Vezha.LiveView.GrpcServices;

public class LiveViewGrpcService : Proto.V1.LiveView.LiveViewBase
{
    private readonly ISessionLeaseService _sessionLease;
    private readonly ILiveViewPublisher _liveViewPublisher;
    private readonly ILogger<LiveViewGrpcService> _logger;

    public LiveViewGrpcService(
        ISessionLeaseService sessionLease,
        ILiveViewPublisher liveViewPublisher,
        ILogger<LiveViewGrpcService> logger)
    {
        _sessionLease = sessionLease;
        _liveViewPublisher = liveViewPublisher;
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

        // Send initial status
        await responseStream.WriteAsync(new LiveViewResponse
        {
            Status = new LiveViewStatus
            {
                IngestMode = IngestMode.Active,
                ServerOnline = isOnline,
                IngressInstanceId = owner ?? "",
                BufferStart = Timestamp.FromDateTime(DateTime.UtcNow.AddMinutes(-10)),
                BufferEnd = Timestamp.FromDateTime(DateTime.UtcNow)
            }
        });

        // Stream telemetry samples from Redis pub/sub
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(context.CancellationToken);

        // Background task: periodic status checks
        _ = Task.Run(async () =>
        {
            try
            {
                using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
                while (await timer.WaitForNextTickAsync(cts.Token))
                {
                    var currentOwner = await _sessionLease.GetOwnerAsync(serverId, cts.Token);
                    var currentlyOnline = currentOwner is not null;

                    if (currentlyOnline != isOnline)
                    {
                        isOnline = currentlyOnline;
                        await responseStream.WriteAsync(new LiveViewResponse
                        {
                            Status = new LiveViewStatus
                            {
                                IngestMode = IngestMode.Active,
                                ServerOnline = isOnline,
                                IngressInstanceId = currentOwner ?? ""
                            }
                        });
                    }
                }
            }
            catch (OperationCanceledException) { }
        }, cts.Token);

        // Main loop: stream telemetry samples
        try
        {
            await foreach (var sampleBytes in _liveViewPublisher.SubscribeAsync(serverId, cts.Token))
            {
                var sample = TelemetrySample.Parser.ParseFrom(sampleBytes);
                await responseStream.WriteAsync(new LiveViewResponse
                {
                    Telemetry = sample
                });
            }
        }
        catch (OperationCanceledException) { }
        finally
        {
            cts.Cancel();
        }
    }
}
