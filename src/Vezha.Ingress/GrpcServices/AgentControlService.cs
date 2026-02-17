using System.Text.Json;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using MassTransit;
using Microsoft.EntityFrameworkCore;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Vezha.Domain.Messages;
using Vezha.Ingress.Services;
using Vezha.Proto.V1;

namespace Vezha.Ingress.GrpcServices;

public class AgentControlService : AgentControl.AgentControlBase
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ISessionLeaseService _sessionLease;
    private readonly IGeoIpService _geoIp;
    private readonly LiveViewBuffer _liveViewBuffer;
    private readonly IPublishEndpoint _publishEndpoint;
    private readonly IRemoteSessionPublisher _remoteSession;
    private readonly ICommandPublisher _commandPublisher;
    private readonly ILogger<AgentControlService> _logger;
    private readonly string _instanceId;

    private static readonly Prometheus.Gauge ConnectedServers = Prometheus.Metrics
        .CreateGauge("vezha_connected_servers", "Number of currently connected servers");
    private static readonly Prometheus.Gauge IgnoredServers = Prometheus.Metrics
        .CreateGauge("vezha_ignored_servers", "Number of connected servers in IGNORE mode");
    private static readonly Prometheus.Counter TelemetrySamplesTotal = Prometheus.Metrics
        .CreateCounter("vezha_telemetry_samples_total", "Total telemetry samples received");

    public AgentControlService(
        IServiceScopeFactory scopeFactory,
        ISessionLeaseService sessionLease,
        IGeoIpService geoIp,
        LiveViewBuffer liveViewBuffer,
        IPublishEndpoint publishEndpoint,
        IRemoteSessionPublisher remoteSession,
        ICommandPublisher commandPublisher,
        ILogger<AgentControlService> logger,
        IConfiguration configuration)
    {
        _scopeFactory = scopeFactory;
        _sessionLease = sessionLease;
        _geoIp = geoIp;
        _liveViewBuffer = liveViewBuffer;
        _publishEndpoint = publishEndpoint;
        _remoteSession = remoteSession;
        _commandPublisher = commandPublisher;
        _logger = logger;
        _instanceId = configuration.GetValue("INSTANCE_ID", Guid.NewGuid().ToString())!;
    }

    public override async Task AgentStream(
        IAsyncStreamReader<AgentToServer> requestStream,
        IServerStreamWriter<ServerToAgent> responseStream,
        ServerCallContext context)
    {
        if (!await requestStream.MoveNext(context.CancellationToken))
            return;

        var firstMessage = requestStream.Current;
        if (firstMessage.PayloadCase != AgentToServer.PayloadOneofCase.Hello)
        {
            _logger.LogWarning("First message is not Hello");
            return;
        }

        var hello = firstMessage.Hello;
        var serverId = Guid.Parse(hello.ServerId);

        // Look up server and compute admission
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<IBusinessDbContext>();

        var server = await db.Servers
            .Include(s => s.Cluster)
            .ThenInclude(c => c.Owner)
            .FirstOrDefaultAsync(s => s.Id == serverId, context.CancellationToken);

        if (server is null)
        {
            await responseStream.WriteAsync(new ServerToAgent
            {
                Welcome = new Welcome
                {
                    Admission = Proto.V1.AdmissionStatus.Rejected,
                    RejectionReason = Proto.V1.RejectionReason.ServerNotFound,
                    RejectionMessage = "Server not found"
                }
            });
            return;
        }

        var owner = server.Cluster.Owner;
        var observedIp = context.Peer;

        // Compute effective IP
        var effectiveIp = observedIp;
        if (!hello.ProxyInUse && !string.IsNullOrEmpty(observedIp))
            effectiveIp = observedIp;
        else if (hello.ProxyInUse && !string.IsNullOrEmpty(hello.AgentPublicIp))
            effectiveIp = hello.AgentPublicIp;

        // Pin IP on first connect
        if (server.PinnedIp is null)
        {
            server.PinnedIp = effectiveIp;
            await db.SaveChangesAsync(context.CancellationToken);
        }

        // IP mismatch check
        var ipPolicy = owner.IpMismatchPolicy;
        var ignoreReasons = new List<Proto.V1.IgnoreReason>();
        var ingestMode = Proto.V1.IngestMode.Active;

        if (server.PinnedIp != effectiveIp && ipPolicy == Domain.Enums.IpMismatchPolicy.Reject)
        {
            await responseStream.WriteAsync(new ServerToAgent
            {
                Welcome = new Welcome
                {
                    Admission = Proto.V1.AdmissionStatus.Rejected,
                    RejectionReason = Proto.V1.RejectionReason.IpMismatchRejected,
                    RejectionMessage = "IP mismatch"
                }
            });
            return;
        }

        if (server.PinnedIp != effectiveIp && ipPolicy == Domain.Enums.IpMismatchPolicy.Ignore)
        {
            ingestMode = Proto.V1.IngestMode.Ignore;
            ignoreReasons.Add(Proto.V1.IgnoreReason.IpMismatch);
        }

        // License check
        if (owner.LicenseExpiresAt.HasValue && owner.LicenseExpiresAt.Value < DateTime.UtcNow)
        {
            ingestMode = Proto.V1.IngestMode.Ignore;
            ignoreReasons.Add(Proto.V1.IgnoreReason.LicenseExpired);
        }

        // Platform pause check
        if (server.PlatformPaused || owner.PlatformPaused)
        {
            ingestMode = Proto.V1.IngestMode.Ignore;
            ignoreReasons.Add(Proto.V1.IgnoreReason.PlatformPaused);
        }

        // GeoIP check
        var geoResult = _geoIp.Lookup(effectiveIp);
        if (geoResult is not null)
        {
            var geoBlocks = await db.GeoBlocks
                .Where(g => g.UserId == owner.Id)
                .ToListAsync(context.CancellationToken);

            var isBlocked = geoBlocks.Any(b =>
                (b.Level == GeoBlockLevel.Continent && b.Code == geoResult.ContinentCode) ||
                (b.Level == GeoBlockLevel.Country && b.Code == geoResult.CountryCode) ||
                (b.Level == GeoBlockLevel.Subdivision && b.Code == geoResult.SubdivisionCode) ||
                (b.Level == GeoBlockLevel.City && b.Code == geoResult.City));

            if (isBlocked)
            {
                ingestMode = Proto.V1.IngestMode.Ignore;
                ignoreReasons.Add(Proto.V1.IgnoreReason.GeoBlocked);
            }
        }

        // Acquire session lease ("new wins")
        await _sessionLease.TryAcquireAsync(serverId, _instanceId, context.CancellationToken);

        // Determine license level
        var licenseLevel = owner.LicenseLevel switch
        {
            Domain.Enums.LicenseLevel.Level360 => Proto.V1.LicenseLevel._360,
            Domain.Enums.LicenseLevel.Level720 => Proto.V1.LicenseLevel._720,
            Domain.Enums.LicenseLevel.Total => Proto.V1.LicenseLevel.Total,
            _ => Proto.V1.LicenseLevel._360
        };

        // Create write queue for thread-safe writes
        await using var writeQueue = new GrpcWriteQueue(responseStream, context.CancellationToken);

        // Send Welcome
        var welcome = new Welcome
        {
            Admission = Proto.V1.AdmissionStatus.Admitted,
            IngestMode = ingestMode,
            EffectiveLicense = licenseLevel,
            IpMismatchPolicy = ipPolicy switch
            {
                Domain.Enums.IpMismatchPolicy.Reject => Proto.V1.IpMismatchPolicy.Reject,
                Domain.Enums.IpMismatchPolicy.Ignore => Proto.V1.IpMismatchPolicy.Ignore,
                Domain.Enums.IpMismatchPolicy.Allow => Proto.V1.IpMismatchPolicy.Allow,
                _ => Proto.V1.IpMismatchPolicy.Reject
            },
            EffectiveIp = effectiveIp ?? "",
            PinnedIp = server.PinnedIp ?? "",
            MetricConfig = new MetricConfig
            {
                TopnSize = int.Parse(Environment.GetEnvironmentVariable("VEZHA_TOPN_DEFAULT") ?? "50")
            }
        };

        if (owner.LicenseExpiresAt.HasValue)
            welcome.LicenseExpiresAt = Timestamp.FromDateTime(DateTime.SpecifyKind(owner.LicenseExpiresAt.Value, DateTimeKind.Utc));

        welcome.IgnoreReasons.AddRange(ignoreReasons);

        await writeQueue.EnqueueAsync(new ServerToAgent { Welcome = welcome });

        // Publish connected event
        await _publishEndpoint.Publish(new AgentSessionConnected(
            serverId, server.ClusterId, hello.SessionId, _instanceId, effectiveIp ?? "", DateTime.UtcNow));

        _logger.LogInformation("Server {ServerId} connected, ingest={IngestMode}", serverId, ingestMode);
        ConnectedServers.Inc();
        if (ingestMode == Proto.V1.IngestMode.Ignore)
            IgnoredServers.Inc();

        // Lease renewal timer
        using var leaseTimer = new PeriodicTimer(TimeSpan.FromSeconds(10));
        var leaseCts = CancellationTokenSource.CreateLinkedTokenSource(context.CancellationToken);

        // Track active remote session relay tasks
        var relayTasks = new Dictionary<string, CancellationTokenSource>();

        _ = Task.Run(async () =>
        {
            while (await leaseTimer.WaitForNextTickAsync(leaseCts.Token))
            {
                var renewed = await _sessionLease.RenewAsync(serverId, _instanceId, leaseCts.Token);
                if (!renewed)
                {
                    _logger.LogWarning("Session lease lost for {ServerId}", serverId);
                    writeQueue.TryEnqueue(new ServerToAgent
                    {
                        SessionEvicted = new SessionEvicted { Reason = "Session taken by new connection" }
                    });
                    leaseCts.Cancel();
                    break;
                }
            }
        }, leaseCts.Token);

        // Command subscription: relay commands from Redis to agent via write queue
        _ = Task.Run(async () =>
        {
            try
            {
                await foreach (var cmdBytes in _commandPublisher.SubscribeCommandsAsync(serverId, leaseCts.Token))
                {
                    var serverToAgent = ServerToAgent.Parser.ParseFrom(cmdBytes);
                    await writeQueue.EnqueueAsync(serverToAgent, leaseCts.Token);
                }
            }
            catch (OperationCanceledException) { }
        }, leaseCts.Token);

        try
        {
            // Main message loop
            while (await requestStream.MoveNext(leaseCts.Token))
            {
                var msg = requestStream.Current;

                switch (msg.PayloadCase)
                {
                    case AgentToServer.PayloadOneofCase.Telemetry:
                        if (ingestMode == Proto.V1.IngestMode.Active)
                        {
                            _liveViewBuffer.AddSample(serverId, msg.Telemetry);
                            TelemetrySamplesTotal.Inc();

                            var metrics = msg.Telemetry.Metrics.Select(m => new MetricPointMessage(
                                m.MetricKey, new Dictionary<string, string>(m.Labels), m.Value)).ToList();

                            var groups = msg.Telemetry.ProcessGroups.Select(pg => new ProcessGroupMessage(
                                pg.GroupKind.ToString(), pg.GroupId,
                                new Dictionary<string, string>(pg.Labels),
                                pg.Metrics.Select(m => new MetricPointMessage(
                                    m.MetricKey, new Dictionary<string, string>(m.Labels), m.Value)).ToList(),
                                pg.IsWatched)).ToList();

                            await _publishEndpoint.Publish(new TelemetryAccepted(
                                serverId, server.ClusterId, hello.SessionId, msg.Telemetry.Seq,
                                msg.Telemetry.Timestamp?.ToDateTime() ?? DateTime.UtcNow,
                                metrics, groups));
                        }
                        break;

                    case AgentToServer.PayloadOneofCase.Heartbeat:
                        _logger.LogDebug("Heartbeat from {ServerId}", serverId);
                        break;

                    case AgentToServer.PayloadOneofCase.UserSessionEvent:
                        await _publishEndpoint.Publish(new UserSessionEventMessage(
                            serverId, server.ClusterId, hello.SessionId,
                            msg.UserSessionEvent.EventType.ToString(),
                            msg.UserSessionEvent.Username, msg.UserSessionEvent.Method,
                            msg.UserSessionEvent.SourceIp, msg.UserSessionEvent.LogonId,
                            msg.UserSessionEvent.Timestamp?.ToDateTime() ?? DateTime.UtcNow));
                        break;

                    case AgentToServer.PayloadOneofCase.RemovableStorageEvent:
                        await _publishEndpoint.Publish(new RemovableStorageEventMessage(
                            serverId, server.ClusterId, hello.SessionId,
                            msg.RemovableStorageEvent.EventType.ToString(),
                            msg.RemovableStorageEvent.DeviceId, msg.RemovableStorageEvent.Mountpoint,
                            msg.RemovableStorageEvent.FsType,
                            msg.RemovableStorageEvent.TotalBytes, msg.RemovableStorageEvent.FreeBytes,
                            msg.RemovableStorageEvent.FreeDeltaBytes, msg.RemovableStorageEvent.FreeDeltaAvailable,
                            msg.RemovableStorageEvent.Timestamp?.ToDateTime() ?? DateTime.UtcNow));
                        break;

                    case AgentToServer.PayloadOneofCase.CommandResult:
                        _logger.LogInformation("Command result from {ServerId}: {CommandId} success={Success}",
                            serverId, msg.CommandResult.CommandId, msg.CommandResult.Success);
                        break;

                    case AgentToServer.PayloadOneofCase.TerminalData:
                        await _remoteSession.PublishToClientAsync(
                            serverId, msg.TerminalData.SessionId, "terminal",
                            msg.TerminalData.ToByteArray(), leaseCts.Token);
                        break;

                    case AgentToServer.PayloadOneofCase.VncData:
                        await _remoteSession.PublishToClientAsync(
                            serverId, msg.VncData.SessionId, "vnc",
                            msg.VncData.ToByteArray(), leaseCts.Token);
                        break;
                }
            }
        }
        catch (OperationCanceledException) { }
        finally
        {
            // Cancel all relay tasks
            foreach (var cts in relayTasks.Values)
            {
                cts.Cancel();
                cts.Dispose();
            }

            leaseCts.Cancel();
            await _sessionLease.ReleaseAsync(serverId, _instanceId);
            _liveViewBuffer.RemoveServer(serverId);
            ConnectedServers.Dec();
            if (ingestMode == Proto.V1.IngestMode.Ignore)
                IgnoredServers.Dec();

            await _publishEndpoint.Publish(new AgentSessionDisconnected(
                serverId, server.ClusterId, hello.SessionId, "stream_ended", DateTime.UtcNow));

            _logger.LogInformation("Server {ServerId} disconnected", serverId);
        }
    }
}
