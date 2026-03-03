using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Moq;
using StackExchange.Redis;
using Vezha.Domain.Entities;
using Vezha.Domain.Interfaces;
using Vezha.Domain.Messages;
using Vezha.Ingress.GrpcServices;
using Vezha.Ingress.Services;
using Vezha.Proto.V1;
using Vezha.UnitTests.Helpers;
using Xunit;
using DomainEnums = Vezha.Domain.Enums;

namespace Vezha.UnitTests.Services;

public class AgentControlServiceTests
{
    private readonly Infrastructure.Data.BusinessDbContext _db;
    private readonly Mock<ISessionLeaseService> _mockSessionLease;
    private readonly Mock<IGeoIpService> _mockGeoIp;
    private readonly Mock<IEventBus> _mockPublish;
    private readonly Mock<IRemoteSessionPublisher> _mockRemoteSession;
    private readonly Mock<ICommandPublisher> _mockCommandPublisher;
    private readonly Mock<ILogger<AgentControlService>> _mockLogger;
    private readonly LiveViewBuffer _liveViewBuffer;
    private readonly IConfiguration _configuration;
    private readonly Mock<IServiceScopeFactory> _mockScopeFactory;
    private readonly Mock<IConnectionMultiplexer> _mockRedis;
    private readonly string _instanceId = "test-instance-1";

    public AgentControlServiceTests()
    {
        _db = TestDbContextHelper.CreateInMemoryContext();
        _mockSessionLease = new Mock<ISessionLeaseService>();
        _mockGeoIp = new Mock<IGeoIpService>();
        _mockPublish = new Mock<IEventBus>();
        _mockRemoteSession = new Mock<IRemoteSessionPublisher>();
        _mockCommandPublisher = new Mock<ICommandPublisher>();
        _mockLogger = new Mock<ILogger<AgentControlService>>();

        var bufferConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["LIVEVIEW_BUFFER_MINUTES"] = "10"
            })
            .Build();
        _liveViewBuffer = new LiveViewBuffer(bufferConfig);

        _configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["INSTANCE_ID"] = _instanceId
            })
            .Build();

        // Set up scope factory to provide the same DB context
        var mockScope = new Mock<IServiceScope>();
        var mockServiceProvider = new Mock<IServiceProvider>();
        mockServiceProvider
            .Setup(sp => sp.GetService(typeof(IBusinessDbContext)))
            .Returns(_db);
        mockScope
            .Setup(s => s.ServiceProvider)
            .Returns(mockServiceProvider.Object);
        _mockScopeFactory = new Mock<IServiceScopeFactory>();
        _mockScopeFactory
            .Setup(f => f.CreateScope())
            .Returns(mockScope.Object);

        _mockSessionLease
            .Setup(s => s.TryAcquireAsync(It.IsAny<Guid>(), It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(true);
        _mockSessionLease
            .Setup(s => s.RenewAsync(It.IsAny<Guid>(), It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(true);

        // Command publisher returns empty async enumerable by default
        _mockCommandPublisher
            .Setup(c => c.SubscribeCommandsAsync(It.IsAny<Guid>(), It.IsAny<CancellationToken>()))
            .Returns(EmptyAsyncEnumerable<byte[]>());

        // Set up Redis mock so LoadActiveWatchesAsync doesn't throw
        _mockRedis = new Mock<IConnectionMultiplexer>();
        var mockRedisDb = new Mock<IDatabase>();
        var mockRedisServer = new Mock<IServer>();
        var endpoint = new System.Net.DnsEndPoint("localhost", 6379);
        _mockRedis
            .Setup(r => r.GetEndPoints(It.IsAny<bool>()))
            .Returns(new System.Net.EndPoint[] { endpoint });
        _mockRedis
            .Setup(r => r.GetDatabase(It.IsAny<int>(), It.IsAny<object>()))
            .Returns(mockRedisDb.Object);
        _mockRedis
            .Setup(r => r.GetServer(It.IsAny<System.Net.EndPoint>(), It.IsAny<object>()))
            .Returns(mockRedisServer.Object);
        mockRedisServer
            .Setup(s => s.KeysAsync(
                It.IsAny<int>(), It.IsAny<RedisValue>(),
                It.IsAny<int>(), It.IsAny<long>(),
                It.IsAny<int>(), It.IsAny<CommandFlags>()))
            .Returns(EmptyAsyncEnumerable<RedisKey>());
    }

    private AgentControlService CreateService()
    {
        return new AgentControlService(
            _mockScopeFactory.Object,
            _mockSessionLease.Object,
            _mockGeoIp.Object,
            _mockRedis.Object,
            _liveViewBuffer,
            _mockPublish.Object,
            _mockRemoteSession.Object,
            _mockCommandPublisher.Object,
            Mock.Of<ICommandResultStore>(),
            Mock.Of<IAuditService>(),
            _mockLogger.Object,
            _configuration);
    }

    private (User Owner, Cluster Cluster, Vezha.Domain.Entities.Server Server) SeedServerWithOwner(
        DomainEnums.LicenseLevel licenseLevel = DomainEnums.LicenseLevel.Level360,
        DomainEnums.IpMismatchPolicy ipPolicy = DomainEnums.IpMismatchPolicy.Reject,
        DateTime? licenseExpiresAt = null,
        bool ownerPaused = false,
        bool serverPaused = false,
        string? pinnedIp = null)
    {
        var customer = new Customer
        {
            Id = Guid.NewGuid(),
            Name = "TestCustomer",
            LicenseLevel = licenseLevel,
            LicenseExpiresAt = licenseExpiresAt,
            PlatformPaused = ownerPaused,
            CreatedAt = DateTime.UtcNow.AddDays(-31)
        };
        _db.Customers.Add(customer);

        var owner = new User
        {
            Id = Guid.NewGuid(),
            Name = "TestOwner",
            Email = $"owner-{Guid.NewGuid():N}@test.com",
            PasswordHash = "not-a-real-hash",
            CustomerId = customer.Id,
            CreatedAt = DateTime.UtcNow
        };
        _db.Users.Add(owner);

        var cluster = new Cluster
        {
            Id = Guid.NewGuid(),
            OwnerId = owner.Id,
            Name = "TestCluster",
            IpMismatchPolicy = ipPolicy,
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);

        var server = new Vezha.Domain.Entities.Server
        {
            Id = Guid.NewGuid(),
            ClusterId = cluster.Id,
            Name = "test-server",
            Hostname = "test-host",
            Os = "Linux 5.15 x86_64",
            PinnedIp = pinnedIp,
            PlatformPaused = serverPaused,
            CreatedAt = DateTime.UtcNow
        };
        _db.Servers.Add(server);
        _db.SaveChanges();

        return (owner, cluster, server);
    }

    private static Hello CreateHello(Guid serverId, string sessionId = "sess-1", string agentPublicIp = "")
    {
        return new Hello
        {
            ServerId = serverId.ToString(),
            AgentVersion = "1.0.0",
            Hostname = "test-host",
            Os = "Linux",
            OsVersion = "5.15",
            Arch = "x86_64",
            SessionId = sessionId,
            ProxyInUse = false,
            AgentPublicIp = agentPublicIp
        };
    }

    private static ServerCallContext CreateMockCallContext(CancellationToken ct = default, string peer = "127.0.0.1")
    {
        return GrpcTestHelpers.CreateMockServerCallContext(ct, peer);
    }

    private static async IAsyncEnumerable<T> EmptyAsyncEnumerable<T>()
    {
        await Task.CompletedTask;
        yield break;
    }

    /// <summary>
    /// Waits for the GrpcWriteQueue background task to flush at
    /// least <paramref name="minCount"/> messages to the writer.
    /// </summary>
    private static async Task WaitForWrittenAsync<T>(
        CaptureServerStreamWriter<T> writer, int minCount,
        int timeoutMs = 2000) where T : class
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (writer.Written.Count < minCount && sw.ElapsedMilliseconds < timeoutMs)
            await Task.Delay(10);
    }

    [Fact]
    public async Task NoMessages_ReturnsImmediately()
    {
        var service = CreateService();
        var reader = new MockAsyncStreamReader<AgentToServer>(Array.Empty<AgentToServer>());
        var writer = new CaptureServerStreamWriter<ServerToAgent>();
        var ctx = CreateMockCallContext();

        await service.AgentStream(reader, writer, ctx);

        Assert.Empty(writer.Written);
    }

    [Fact]
    public async Task NotHelloFirst_ReturnsWithoutWelcome()
    {
        var service = CreateService();
        var messages = new[]
        {
            new AgentToServer { Telemetry = new TelemetrySample { Seq = 1 } }
        };
        var reader = new MockAsyncStreamReader<AgentToServer>(messages);
        var writer = new CaptureServerStreamWriter<ServerToAgent>();
        var ctx = CreateMockCallContext();

        await service.AgentStream(reader, writer, ctx);

        Assert.Empty(writer.Written);
    }

    [Fact]
    public async Task ServerNotFound_SendsRejectedWelcome()
    {
        var service = CreateService();
        var nonExistentServerId = Guid.NewGuid();
        var messages = new[]
        {
            new AgentToServer { Hello = CreateHello(nonExistentServerId) }
        };
        var reader = new MockAsyncStreamReader<AgentToServer>(messages);
        var writer = new CaptureServerStreamWriter<ServerToAgent>();
        var ctx = CreateMockCallContext();

        await service.AgentStream(reader, writer, ctx);

        Assert.Single(writer.Written);
        var welcome = writer.Written[0].Welcome;
        Assert.NotNull(welcome);
        Assert.Equal(Proto.V1.AdmissionStatus.Rejected, welcome.Admission);
        Assert.Equal(Proto.V1.RejectionReason.ServerNotFound, welcome.RejectionReason);
    }

    [Fact]
    public async Task IpMismatchReject_SendsRejectedWelcome()
    {
        var (_, _, server) = SeedServerWithOwner(
            ipPolicy: DomainEnums.IpMismatchPolicy.Reject,
            pinnedIp: "10.0.0.1");

        var service = CreateService();
        var messages = new[]
        {
            new AgentToServer { Hello = CreateHello(server.Id) }
        };
        var reader = new MockAsyncStreamReader<AgentToServer>(messages);
        var writer = new CaptureServerStreamWriter<ServerToAgent>();
        // Peer is "127.0.0.1" which differs from pinned "10.0.0.1"
        var ctx = CreateMockCallContext();

        await service.AgentStream(reader, writer, ctx);

        Assert.Single(writer.Written);
        var welcome = writer.Written[0].Welcome;
        Assert.NotNull(welcome);
        Assert.Equal(Proto.V1.AdmissionStatus.Rejected, welcome.Admission);
        Assert.Equal(Proto.V1.RejectionReason.IpMismatchRejected, welcome.RejectionReason);
    }

    [Fact]
    public async Task IpMismatchIgnore_SendsAdmittedWithIgnoreMode()
    {
        var (_, _, server) = SeedServerWithOwner(
            ipPolicy: DomainEnums.IpMismatchPolicy.Ignore,
            pinnedIp: "10.0.0.1");

        var service = CreateService();
        var messages = new[]
        {
            new AgentToServer { Hello = CreateHello(server.Id) }
        };
        var reader = new MockAsyncStreamReader<AgentToServer>(messages);
        var writer = new CaptureServerStreamWriter<ServerToAgent>();
        var ctx = CreateMockCallContext();

        await service.AgentStream(reader, writer, ctx);
        await WaitForWrittenAsync(writer, 1);

        // First message is Welcome, then disconnect happens
        Assert.True(writer.Written.Count >= 1);
        var welcome = writer.Written[0].Welcome;
        Assert.NotNull(welcome);
        Assert.Equal(Proto.V1.AdmissionStatus.Admitted, welcome.Admission);
        Assert.Equal(Proto.V1.IngestMode.Ignore, welcome.IngestMode);
        Assert.Contains(Proto.V1.IgnoreReason.IpMismatch, welcome.IgnoreReasons);
    }

    [Fact]
    public async Task IpMismatchAllow_SendsAdmittedActive()
    {
        var (_, _, server) = SeedServerWithOwner(
            ipPolicy: DomainEnums.IpMismatchPolicy.Allow,
            pinnedIp: "10.0.0.1");

        var service = CreateService();
        var messages = new[]
        {
            new AgentToServer { Hello = CreateHello(server.Id) }
        };
        var reader = new MockAsyncStreamReader<AgentToServer>(messages);
        var writer = new CaptureServerStreamWriter<ServerToAgent>();
        var ctx = CreateMockCallContext();

        await service.AgentStream(reader, writer, ctx);
        await WaitForWrittenAsync(writer, 1);

        Assert.True(writer.Written.Count >= 1);
        var welcome = writer.Written[0].Welcome;
        Assert.NotNull(welcome);
        Assert.Equal(Proto.V1.AdmissionStatus.Admitted, welcome.Admission);
        Assert.Equal(Proto.V1.IngestMode.Active, welcome.IngestMode);
    }

    [Fact]
    public async Task LicenseExpired_SetsIgnoreMode()
    {
        var (_, _, server) = SeedServerWithOwner(
            licenseExpiresAt: DateTime.UtcNow.AddDays(-1),
            pinnedIp: "127.0.0.1");

        var service = CreateService();
        var messages = new[]
        {
            new AgentToServer { Hello = CreateHello(server.Id) }
        };
        var reader = new MockAsyncStreamReader<AgentToServer>(messages);
        var writer = new CaptureServerStreamWriter<ServerToAgent>();
        var ctx = CreateMockCallContext();

        await service.AgentStream(reader, writer, ctx);
        await WaitForWrittenAsync(writer, 1);

        Assert.True(writer.Written.Count >= 1);
        var welcome = writer.Written[0].Welcome;
        Assert.NotNull(welcome);
        Assert.Equal(Proto.V1.AdmissionStatus.Admitted, welcome.Admission);
        Assert.Equal(Proto.V1.IngestMode.Ignore, welcome.IngestMode);
        Assert.Contains(Proto.V1.IgnoreReason.LicenseExpired, welcome.IgnoreReasons);
    }

    [Fact]
    public async Task PlatformPaused_SetsIgnoreMode()
    {
        var (_, _, server) = SeedServerWithOwner(
            ownerPaused: true,
            pinnedIp: "127.0.0.1");

        var service = CreateService();
        var messages = new[]
        {
            new AgentToServer { Hello = CreateHello(server.Id) }
        };
        var reader = new MockAsyncStreamReader<AgentToServer>(messages);
        var writer = new CaptureServerStreamWriter<ServerToAgent>();
        var ctx = CreateMockCallContext();

        await service.AgentStream(reader, writer, ctx);
        await WaitForWrittenAsync(writer, 1);

        Assert.True(writer.Written.Count >= 1);
        var welcome = writer.Written[0].Welcome;
        Assert.NotNull(welcome);
        Assert.Equal(Proto.V1.IngestMode.Ignore, welcome.IngestMode);
        Assert.Contains(Proto.V1.IgnoreReason.PlatformPaused, welcome.IgnoreReasons);
    }

    [Fact]
    public async Task GeoBlocked_SetsIgnoreMode()
    {
        var (owner, _, server) = SeedServerWithOwner(pinnedIp: "127.0.0.1");

        _db.GeoBlocks.Add(new GeoBlock
        {
            Id = Guid.NewGuid(),
            CustomerId = owner.CustomerId,
            Level = DomainEnums.GeoBlockLevel.Country,
            Code = "US",
            CreatedAt = DateTime.UtcNow
        });
        _db.SaveChanges();

        _mockGeoIp.Setup(g => g.Lookup("127.0.0.1"))
            .Returns(new Vezha.Domain.Interfaces.GeoIpResult("NA", "US", "CA", "Los Angeles"));

        var service = CreateService();
        var messages = new[]
        {
            new AgentToServer { Hello = CreateHello(server.Id) }
        };
        var reader = new MockAsyncStreamReader<AgentToServer>(messages);
        var writer = new CaptureServerStreamWriter<ServerToAgent>();
        var ctx = CreateMockCallContext();

        await service.AgentStream(reader, writer, ctx);
        await WaitForWrittenAsync(writer, 1);

        Assert.True(writer.Written.Count >= 1);
        var welcome = writer.Written[0].Welcome;
        Assert.NotNull(welcome);
        Assert.Equal(Proto.V1.IngestMode.Ignore, welcome.IngestMode);
        Assert.Contains(Proto.V1.IgnoreReason.GeoBlocked, welcome.IgnoreReasons);
    }

    [Fact]
    public async Task FirstConnect_PinsIp()
    {
        var (_, _, server) = SeedServerWithOwner(pinnedIp: null);
        Assert.Null(server.PinnedIp);

        var service = CreateService();
        var messages = new[]
        {
            new AgentToServer { Hello = CreateHello(server.Id) }
        };
        var reader = new MockAsyncStreamReader<AgentToServer>(messages);
        var writer = new CaptureServerStreamWriter<ServerToAgent>();
        var ctx = CreateMockCallContext(peer: "192.168.1.100");

        await service.AgentStream(reader, writer, ctx);

        // Reload from DB
        var updatedServer = await _db.Servers.FindAsync(server.Id);
        Assert.NotNull(updatedServer);
        Assert.Equal("192.168.1.100", updatedServer.PinnedIp);
    }

    [Fact]
    public async Task LicenseLevel360_Maps()
    {
        var (_, _, server) = SeedServerWithOwner(
            licenseLevel: DomainEnums.LicenseLevel.Level360,
            pinnedIp: "127.0.0.1");

        var service = CreateService();
        var messages = new[]
        {
            new AgentToServer { Hello = CreateHello(server.Id) }
        };
        var reader = new MockAsyncStreamReader<AgentToServer>(messages);
        var writer = new CaptureServerStreamWriter<ServerToAgent>();
        var ctx = CreateMockCallContext();

        await service.AgentStream(reader, writer, ctx);
        await WaitForWrittenAsync(writer, 1);

        var welcome = writer.Written[0].Welcome;
        Assert.Equal(Proto.V1.LicenseLevel._360, welcome.EffectiveLicense);
    }

    [Fact]
    public async Task LicenseLevel720_Maps()
    {
        var (_, _, server) = SeedServerWithOwner(
            licenseLevel: DomainEnums.LicenseLevel.Level720,
            pinnedIp: "127.0.0.1");

        var service = CreateService();
        var messages = new[]
        {
            new AgentToServer { Hello = CreateHello(server.Id) }
        };
        var reader = new MockAsyncStreamReader<AgentToServer>(messages);
        var writer = new CaptureServerStreamWriter<ServerToAgent>();
        var ctx = CreateMockCallContext();

        await service.AgentStream(reader, writer, ctx);
        await WaitForWrittenAsync(writer, 1);

        var welcome = writer.Written[0].Welcome;
        Assert.Equal(Proto.V1.LicenseLevel._720, welcome.EffectiveLicense);
    }

    [Fact]
    public async Task LicenseLevelTotal_Maps()
    {
        var (_, _, server) = SeedServerWithOwner(
            licenseLevel: DomainEnums.LicenseLevel.Total,
            pinnedIp: "127.0.0.1");

        var service = CreateService();
        var messages = new[]
        {
            new AgentToServer { Hello = CreateHello(server.Id) }
        };
        var reader = new MockAsyncStreamReader<AgentToServer>(messages);
        var writer = new CaptureServerStreamWriter<ServerToAgent>();
        var ctx = CreateMockCallContext();

        await service.AgentStream(reader, writer, ctx);
        await WaitForWrittenAsync(writer, 1);

        var welcome = writer.Written[0].Welcome;
        Assert.Equal(Proto.V1.LicenseLevel.Total, welcome.EffectiveLicense);
    }

    [Fact]
    public async Task TelemetryActive_AddedToBufferAndPublished()
    {
        var (_, _, server) = SeedServerWithOwner(pinnedIp: "127.0.0.1");

        var service = CreateService();
        var telemetrySample = new TelemetrySample
        {
            ServerId = server.Id.ToString(),
            SessionId = "sess-1",
            Seq = 1,
            Timestamp = Timestamp.FromDateTime(DateTime.UtcNow)
        };
        telemetrySample.Metrics.Add(new MetricPoint
        {
            MetricKey = "cpu.usage",
            Value = 75.0
        });

        var messages = new[]
        {
            new AgentToServer { Hello = CreateHello(server.Id) },
            new AgentToServer { Telemetry = telemetrySample }
        };
        var reader = new MockAsyncStreamReader<AgentToServer>(messages);
        var writer = new CaptureServerStreamWriter<ServerToAgent>();
        var ctx = CreateMockCallContext();

        await service.AgentStream(reader, writer, ctx);

        _mockPublish.Verify(p => p.PublishAsync(
            It.IsAny<TelemetryAccepted>(),
            It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task TelemetryIgnore_DroppedNotPublished()
    {
        var (_, _, server) = SeedServerWithOwner(
            ownerPaused: true,
            pinnedIp: "127.0.0.1");

        var service = CreateService();
        var telemetrySample = new TelemetrySample
        {
            ServerId = server.Id.ToString(),
            SessionId = "sess-1",
            Seq = 1,
            Timestamp = Timestamp.FromDateTime(DateTime.UtcNow)
        };
        telemetrySample.Metrics.Add(new MetricPoint
        {
            MetricKey = "cpu.usage",
            Value = 75.0
        });

        var messages = new[]
        {
            new AgentToServer { Hello = CreateHello(server.Id) },
            new AgentToServer { Telemetry = telemetrySample }
        };
        var reader = new MockAsyncStreamReader<AgentToServer>(messages);
        var writer = new CaptureServerStreamWriter<ServerToAgent>();
        var ctx = CreateMockCallContext();

        await service.AgentStream(reader, writer, ctx);

        // TelemetryAccepted should NOT be published (only AgentSessionConnected and AgentSessionDisconnected)
        _mockPublish.Verify(p => p.PublishAsync(
            It.IsAny<TelemetryAccepted>(),
            It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task UserSessionEvent_Published()
    {
        var (_, _, server) = SeedServerWithOwner(pinnedIp: "127.0.0.1");

        var service = CreateService();
        var userEvent = new Proto.V1.UserSessionEvent
        {
            ServerId = server.Id.ToString(),
            SessionId = "sess-1",
            EventType = UserSessionEventType.LoginSuccess,
            Username = "admin",
            Method = "password",
            SourceIp = "10.0.0.5",
            LogonId = "logon-1",
            Timestamp = Timestamp.FromDateTime(DateTime.UtcNow)
        };

        var messages = new[]
        {
            new AgentToServer { Hello = CreateHello(server.Id) },
            new AgentToServer { UserSessionEvent = userEvent }
        };
        var reader = new MockAsyncStreamReader<AgentToServer>(messages);
        var writer = new CaptureServerStreamWriter<ServerToAgent>();
        var ctx = CreateMockCallContext();

        await service.AgentStream(reader, writer, ctx);

        _mockPublish.Verify(p => p.PublishAsync(
            It.IsAny<UserSessionEventMessage>(),
            It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task RemovableStorageEvent_Published()
    {
        var (_, _, server) = SeedServerWithOwner(pinnedIp: "127.0.0.1");

        var service = CreateService();
        var storageEvent = new Proto.V1.RemovableStorageEvent
        {
            ServerId = server.Id.ToString(),
            SessionId = "sess-1",
            EventType = RemovableStorageEventType.Mounted,
            DeviceId = "usb0",
            Mountpoint = "/mnt/usb",
            FsType = "fat32",
            TotalBytes = 1024000,
            FreeBytes = 512000,
            FreeDeltaBytes = 0,
            FreeDeltaAvailable = false,
            Timestamp = Timestamp.FromDateTime(DateTime.UtcNow)
        };

        var messages = new[]
        {
            new AgentToServer { Hello = CreateHello(server.Id) },
            new AgentToServer { RemovableStorageEvent = storageEvent }
        };
        var reader = new MockAsyncStreamReader<AgentToServer>(messages);
        var writer = new CaptureServerStreamWriter<ServerToAgent>();
        var ctx = CreateMockCallContext();

        await service.AgentStream(reader, writer, ctx);

        _mockPublish.Verify(p => p.PublishAsync(
            It.IsAny<RemovableStorageEventMessage>(),
            It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task Heartbeat_LogsDebug()
    {
        var (_, _, server) = SeedServerWithOwner(pinnedIp: "127.0.0.1");

        var service = CreateService();
        var heartbeat = new HeartbeatEvent
        {
            ServerId = server.Id.ToString(),
            SessionId = "sess-1",
            Seq = 1,
            Timestamp = Timestamp.FromDateTime(DateTime.UtcNow)
        };

        var messages = new[]
        {
            new AgentToServer { Hello = CreateHello(server.Id) },
            new AgentToServer { Heartbeat = heartbeat }
        };
        var reader = new MockAsyncStreamReader<AgentToServer>(messages);
        var writer = new CaptureServerStreamWriter<ServerToAgent>();
        var ctx = CreateMockCallContext();

        await service.AgentStream(reader, writer, ctx);

        _mockLogger.Verify(
            l => l.Log(
                LogLevel.Debug,
                It.IsAny<EventId>(),
                It.Is<It.IsAnyType>((o, t) => o.ToString()!.Contains("Heartbeat")),
                null,
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Once);
    }

    [Fact]
    public async Task CommandResult_LogsInfo()
    {
        var (_, _, server) = SeedServerWithOwner(pinnedIp: "127.0.0.1");

        var service = CreateService();
        var commandResult = new Proto.V1.CommandResult
        {
            CommandId = "cmd-1",
            Success = true,
            Output = "done",
            ExitCode = 0
        };

        var messages = new[]
        {
            new AgentToServer { Hello = CreateHello(server.Id) },
            new AgentToServer { CommandResult = commandResult }
        };
        var reader = new MockAsyncStreamReader<AgentToServer>(messages);
        var writer = new CaptureServerStreamWriter<ServerToAgent>();
        var ctx = CreateMockCallContext();

        await service.AgentStream(reader, writer, ctx);

        _mockLogger.Verify(
            l => l.Log(
                LogLevel.Information,
                It.IsAny<EventId>(),
                It.Is<It.IsAnyType>((o, t) => o.ToString()!.Contains("Command result")),
                null,
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Once);
    }

    [Fact]
    public async Task Disconnect_ReleasesLease()
    {
        var (_, _, server) = SeedServerWithOwner(pinnedIp: "127.0.0.1");

        var service = CreateService();
        var messages = new[]
        {
            new AgentToServer { Hello = CreateHello(server.Id) }
        };
        var reader = new MockAsyncStreamReader<AgentToServer>(messages);
        var writer = new CaptureServerStreamWriter<ServerToAgent>();
        var ctx = CreateMockCallContext();

        await service.AgentStream(reader, writer, ctx);

        _mockSessionLease.Verify(
            s => s.ReleaseAsync(server.Id, _instanceId, It.IsAny<CancellationToken>()),
            Times.Once);

        _mockPublish.Verify(p => p.PublishAsync(
            It.IsAny<AgentSessionDisconnected>(),
            It.IsAny<CancellationToken>()), Times.Once);
    }
}
