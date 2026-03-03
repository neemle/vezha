using System.Text.Json;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Microsoft.EntityFrameworkCore;
using StackExchange.Redis;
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
    private readonly IConnectionMultiplexer _redis;
    private readonly LiveViewBuffer _liveViewBuffer;
    private readonly IEventBus _eventBus;
    private readonly IRemoteSessionPublisher _remoteSession;
    private readonly ICommandPublisher _commandPublisher;
    private readonly ICommandResultStore _commandResultStore;
    private readonly IAuditService _audit;
    private readonly ILogger<AgentControlService> _logger;
    private readonly string _instanceId;

    private static readonly Prometheus.Gauge ConnectedServers = Prometheus.Metrics
        .CreateGauge("vezha_connected_servers", "Number of currently connected servers");
    private static readonly Prometheus.Gauge IgnoredServers = Prometheus.Metrics
        .CreateGauge("vezha_ignored_servers", "Connected servers in IGNORE mode",
            new Prometheus.GaugeConfiguration { LabelNames = new[] { "reason" } });
    private static readonly Prometheus.Counter TelemetrySamplesTotal = Prometheus.Metrics
        .CreateCounter("vezha_telemetry_samples_total", "Total telemetry samples received");

    public AgentControlService(
        IServiceScopeFactory scopeFactory,
        ISessionLeaseService sessionLease,
        IGeoIpService geoIp,
        IConnectionMultiplexer redis,
        LiveViewBuffer liveViewBuffer,
        IEventBus eventBus,
        IRemoteSessionPublisher remoteSession,
        ICommandPublisher commandPublisher,
        ICommandResultStore commandResultStore,
        IAuditService auditService,
        ILogger<AgentControlService> logger,
        IConfiguration configuration)
    {
        _scopeFactory = scopeFactory;
        _sessionLease = sessionLease;
        _geoIp = geoIp;
        _redis = redis;
        _liveViewBuffer = liveViewBuffer;
        _eventBus = eventBus;
        _remoteSession = remoteSession;
        _commandPublisher = commandPublisher;
        _commandResultStore = commandResultStore;
        _audit = auditService;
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
            .ThenInclude(u => u.Customer)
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
        var observedIp = ParseIpFromPeer(context.Peer);

        // Compute effective IP
        var effectiveIp = observedIp;
        if (!hello.ProxyInUse && !string.IsNullOrEmpty(observedIp))
            effectiveIp = observedIp;
        else if (hello.ProxyInUse && !string.IsNullOrEmpty(hello.AgentPublicIp))
            effectiveIp = hello.AgentPublicIp;

        // Pin IP on first connect
        if (server.PinnedIp is null)
            server.PinnedIp = effectiveIp;

        server.ObservedIp = observedIp;
        server.AgentPublicIp = hello.AgentPublicIp;
        server.LastSeenAt = DateTime.UtcNow;
        await db.SaveChangesAsync(context.CancellationToken);

        // IP mismatch check
        var ipPolicy = server.Cluster.IpMismatchPolicy;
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

        // License check (license is on the customer/tenant, not the user)
        var customer = owner.Customer;
        if (customer.LicenseExpiresAt.HasValue && customer.LicenseExpiresAt.Value < DateTime.UtcNow)
        {
            ingestMode = Proto.V1.IngestMode.Ignore;
            ignoreReasons.Add(Proto.V1.IgnoreReason.LicenseExpired);
        }

        // Platform pause check
        if (server.PlatformPaused || customer.PlatformPaused)
        {
            ingestMode = Proto.V1.IngestMode.Ignore;
            ignoreReasons.Add(Proto.V1.IgnoreReason.PlatformPaused);
        }

        // GeoIP check
        var geoResult = _geoIp.Lookup(effectiveIp);
        if (geoResult is not null)
        {
            var geoBlocks = await db.GeoBlocks
                .Where(g => g.CustomerId == owner.CustomerId)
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
        var licenseLevel = customer.EffectiveLicenseLevel switch
        {
            Domain.Enums.LicenseLevel.Level360 => Proto.V1.LicenseLevel._360,
            Domain.Enums.LicenseLevel.Level720 => Proto.V1.LicenseLevel._720,
            Domain.Enums.LicenseLevel.Total => Proto.V1.LicenseLevel.Total,
            _ => Proto.V1.LicenseLevel._360
        };

        // Create write queue for thread-safe writes
        await using var writeQueue = new GrpcWriteQueue(responseStream, context.CancellationToken);

        // Send Welcome
        var metricConfig = new MetricConfig
        {
            TopnSize = int.Parse(Environment.GetEnvironmentVariable("VEZHA_TOPN_DEFAULT") ?? "50"),
            ProcessEntryLimit = int.Parse(Environment.GetEnvironmentVariable("VEZHA_PROCESS_ENTRY_LIMIT") ?? "200")
        };
        metricConfig.Watches.AddRange(await LoadActiveWatchesAsync(serverId));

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
                _ => Proto.V1.IpMismatchPolicy.Allow
            },
            EffectiveIp = effectiveIp ?? "",
            PinnedIp = server.PinnedIp ?? "",
            MetricConfig = metricConfig
        };

        if (customer.LicenseExpiresAt.HasValue)
            welcome.LicenseExpiresAt = Timestamp.FromDateTime(DateTime.SpecifyKind(customer.LicenseExpiresAt.Value, DateTimeKind.Utc));

        welcome.IgnoreReasons.AddRange(ignoreReasons);

        await writeQueue.EnqueueAsync(new ServerToAgent { Welcome = welcome });

        // Audit: agent connected
        await _audit.AppendAsync(
            server.ClusterId, ActorType.Agent, serverId.ToString(),
            AuditAction.Connect, "Server", serverId.ToString(),
            JsonSerializer.Serialize(new { effectiveIp, ingestMode = ingestMode.ToString() }),
            effectiveIp, context.CancellationToken);

        // Publish connected event
        await _eventBus.PublishAsync(new AgentSessionConnected(
            serverId, server.ClusterId, hello.SessionId, _instanceId,
            effectiveIp ?? "", DateTime.UtcNow));

        // Publish policy snapshot so downstream consumers know the current state
        await _eventBus.PublishAsync(new AgentPolicyChanged(
            serverId, server.ClusterId, ingestMode.ToString(),
            ignoreReasons.Select(r => r.ToString()).ToArray(),
            DateTime.UtcNow));

        _logger.LogInformation("Server {ServerId} connected, ingest={IngestMode}",
            serverId, ingestMode);
        ConnectedServers.Inc();
        foreach (var reason in ignoreReasons)
            IgnoredServers.WithLabels(reason.ToString()).Inc();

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

                            // Fire-and-forget: don't block gRPC reads
                            _ = _eventBus.PublishAsync(new TelemetryAccepted(
                                serverId, server.ClusterId, hello.SessionId, msg.Telemetry.Seq,
                                msg.Telemetry.Timestamp?.ToDateTime() ?? DateTime.UtcNow,
                                metrics, groups)).ContinueWith(
                                t => _logger.LogWarning(t.Exception?.GetBaseException(),
                                    "NATS telemetry publish failed for {ServerId}", serverId),
                                TaskContinuationOptions.OnlyOnFaulted);

                            // Debounce LastSeenAt: update every 10th sample
                            if (msg.Telemetry.Seq % 10 == 0)
                                _ = UpdateLastSeenAsync(serverId, leaseCts.Token);
                        }
                        break;

                    case AgentToServer.PayloadOneofCase.Heartbeat:
                        _logger.LogDebug("Heartbeat from {ServerId}", serverId);
                        _ = UpdateLastSeenAsync(serverId, leaseCts.Token);
                        break;

                    case AgentToServer.PayloadOneofCase.UserSessionEvent:
                        await _eventBus.PublishAsync(new UserSessionEventMessage(
                            serverId, server.ClusterId, hello.SessionId,
                            msg.UserSessionEvent.EventType.ToString(),
                            msg.UserSessionEvent.Username, msg.UserSessionEvent.Method,
                            msg.UserSessionEvent.SourceIp, msg.UserSessionEvent.LogonId,
                            msg.UserSessionEvent.Timestamp?.ToDateTime() ?? DateTime.UtcNow));
                        break;

                    case AgentToServer.PayloadOneofCase.RemovableStorageEvent:
                        await _eventBus.PublishAsync(new RemovableStorageEventMessage(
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
                        await _commandResultStore.StoreAsync(
                            msg.CommandResult.CommandId, msg.CommandResult.ToByteArray(), leaseCts.Token);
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
            foreach (var reason in ignoreReasons)
                IgnoredServers.WithLabels(reason.ToString()).Dec();

            // Audit: agent disconnected
            await _audit.AppendAsync(
                server.ClusterId, ActorType.Agent, serverId.ToString(),
                AuditAction.Disconnect, "Server", serverId.ToString(),
                ip: effectiveIp);

            await _eventBus.PublishAsync(new AgentSessionDisconnected(
                serverId, server.ClusterId, hello.SessionId,
                "stream_ended", DateTime.UtcNow));

            _logger.LogInformation("Server {ServerId} disconnected", serverId);
        }
    }

    private async Task UpdateLastSeenAsync(Guid serverId, CancellationToken ct)
    {
        try
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<IBusinessDbContext>();
            var srv = await db.Servers.FindAsync(new object[] { serverId }, ct);
            if (srv is not null)
            {
                srv.LastSeenAt = DateTime.UtcNow;
                await db.SaveChangesAsync(ct);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "LastSeenAt update failed for {ServerId}", serverId);
        }
    }

    private async Task<List<ProcessWatch>> LoadActiveWatchesAsync(Guid serverId)
    {
        var db = _redis.GetDatabase();
        var redisServer = _redis.GetServer(_redis.GetEndPoints()[0]);
        var pattern = $"watch:{serverId}:*";
        var watches = new List<ProcessWatch>();

        await foreach (var key in redisServer.KeysAsync(pattern: pattern))
        {
            var json = await db.StringGetAsync(key);
            if (!json.HasValue) continue;

            using var doc = JsonDocument.Parse((string)json!);
            var root = doc.RootElement;

            var groupKindStr = root.GetProperty("group_kind").GetString() ?? "";
            var kind = System.Enum.TryParse<ProcessGroupKind>(groupKindStr, true, out var k)
                ? k
                : ProcessGroupKind.Unspecified;

            var expiresAt = root.GetProperty("expires_at").GetDateTime();
            watches.Add(new ProcessWatch
            {
                WatchId = root.GetProperty("watch_id").GetString() ?? "",
                GroupKind = kind,
                GroupId = root.GetProperty("group_id").GetString() ?? "",
                IncludeChildren = root.GetProperty("include_children").GetBoolean(),
                ExpiresAt = Timestamp.FromDateTime(
                    DateTime.SpecifyKind(expiresAt, DateTimeKind.Utc))
            });
        }

        return watches;
    }

    /// <summary>
    /// Extracts bare IP from gRPC peer string.
    /// Formats: "ipv4:1.2.3.4:port", "ipv6:[::1]:port", "[::1]:port", "1.2.3.4:port".
    /// </summary>
    private static string ParseIpFromPeer(string peer)
    {
        if (string.IsNullOrEmpty(peer))
            return string.Empty;

        // Strip known protocol prefixes ("ipv4:", "ipv6:")
        var span = peer.AsSpan();
        var colonIdx = span.IndexOf(':');
        if (colonIdx > 0)
        {
            var prefix = span[..colonIdx];
            if (prefix is "ipv4" or "ipv6")
                span = span[(colonIdx + 1)..];
        }

        // Bracketed IPv6: "[::1]:port" -> "::1"
        if (span.Length > 0 && span[0] == '[')
        {
            var close = span.IndexOf(']');
            return close > 0
                ? span[1..close].ToString()
                : span[1..].ToString();
        }

        // Plain IPv4 with port: "1.2.3.4:12345" -> "1.2.3.4"
        var lastColon = span.LastIndexOf(':');
        return lastColon > 0
            ? span[..lastColon].ToString()
            : span.ToString();
    }
}
