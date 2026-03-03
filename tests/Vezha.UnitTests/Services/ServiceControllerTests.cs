using System.Security.Claims;
using Google.Protobuf;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Moq;
using Vezha.BusinessApi.Controllers;
using Vezha.Domain.Entities;
using Vezha.Domain.Interfaces;
using Vezha.Proto.V1;
using Xunit;

using LicenseLevel = Vezha.Domain.Enums.LicenseLevel;

namespace Vezha.UnitTests.Services;

public class ServiceControllerTests
{
    private readonly ServiceController _controller;
    private readonly TestDbContext _db;
    private readonly Mock<ILiveViewPublisher> _liveViewPublisher;
    private readonly Mock<ICommandPublisher> _commandPublisher;
    private readonly Mock<ICommandResultStore> _commandResultStore;
    private readonly Guid _userId = Guid.NewGuid();

    public ServiceControllerTests()
    {
        var options = new DbContextOptionsBuilder<TestDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        _db = new TestDbContext(options);
        _liveViewPublisher = new Mock<ILiveViewPublisher>();
        _commandPublisher = new Mock<ICommandPublisher>();
        _commandResultStore = new Mock<ICommandResultStore>();

        _controller = new ServiceController(
            _db,
            _liveViewPublisher.Object,
            _commandPublisher.Object,
            _commandResultStore.Object,
            Mock.Of<IAuditService>(),
            Mock.Of<Microsoft.Extensions.Logging.ILogger<ServiceController>>());

        SetUser(isPlatformAdmin: true);
    }

    private void SetUser(bool isPlatformAdmin)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, _userId.ToString()),
            new("is_platform_admin", isPlatformAdmin ? "true" : "false")
        };
        var identity = new ClaimsIdentity(claims, "Test");
        _controller.ControllerContext = new ControllerContext
        {
            HttpContext = new DefaultHttpContext
            {
                User = new ClaimsPrincipal(identity)
            }
        };
    }

    private async Task<(Customer customer, User owner, Cluster cluster, Server server)> SeedFullStack(
        LicenseLevel level = LicenseLevel.Level720)
    {
        var customer = new Customer
        {
            Id = Guid.NewGuid(),
            Name = "TestCorp",
            LicenseLevel = level,
            CreatedAt = DateTime.UtcNow.AddDays(-60)
        };
        _db.Customers.Add(customer);

        var owner = new User
        {
            Id = _userId,
            Email = "admin@test.com",
            Name = "Admin",
            PasswordHash = "hash",
            IsPlatformAdmin = true,
            CustomerId = customer.Id,
            CreatedAt = DateTime.UtcNow
        };
        _db.Users.Add(owner);

        var cluster = new Cluster
        {
            Id = Guid.NewGuid(),
            Name = "TestCluster",
            OwnerId = owner.Id,
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);

        var server = new Server
        {
            Id = Guid.NewGuid(),
            ClusterId = cluster.Id,
            Name = "srv-1",
            Hostname = "srv-1.test",
            Os = "linux",
            CreatedAt = DateTime.UtcNow
        };
        _db.Servers.Add(server);
        await _db.SaveChangesAsync();
        return (customer, owner, cluster, server);
    }

    private static byte[] BuildTelemetrySampleWithServices(params ServiceInfo[] services)
    {
        var sample = new TelemetrySample
        {
            ServerId = Guid.NewGuid().ToString(),
            Seq = 1
        };
        sample.Services.AddRange(services);
        return sample.ToByteArray();
    }

    [Fact]
    public async Task GetServices_ReturnsServicesFromLatestTelemetry()
    {
        var (_, _, _, server) = await SeedFullStack();
        var sampleBytes = BuildTelemetrySampleWithServices(
            new ServiceInfo { Name = "nginx.service", DisplayName = "Nginx", Status = "running", Enabled = true },
            new ServiceInfo { Name = "sshd.service", DisplayName = "SSH", Status = "running", Enabled = true });

        _liveViewPublisher
            .Setup(p => p.GetLatestSampleAsync(server.Id, It.IsAny<CancellationToken>()))
            .ReturnsAsync(sampleBytes);

        var result = await _controller.GetServices(server.Id, CancellationToken.None);

        var ok = Assert.IsType<OkObjectResult>(result);
        var services = ok.Value as Array;
        Assert.NotNull(services);
        Assert.Equal(2, services.Length);
    }

    [Fact]
    public async Task GetServices_NoTelemetry_ReturnsEmptyArray()
    {
        var (_, _, _, server) = await SeedFullStack();
        _liveViewPublisher
            .Setup(p => p.GetLatestSampleAsync(server.Id, It.IsAny<CancellationToken>()))
            .ReturnsAsync((byte[]?)null);

        var result = await _controller.GetServices(server.Id, CancellationToken.None);

        var ok = Assert.IsType<OkObjectResult>(result);
        var services = ok.Value as Array;
        Assert.NotNull(services);
        Assert.Empty(services);
    }

    [Fact]
    public async Task GetServices_NoLicense720_ReturnsForbid()
    {
        var (_, _, _, server) = await SeedFullStack(LicenseLevel.Level360);

        var result = await _controller.GetServices(server.Id, CancellationToken.None);

        var objectResult = Assert.IsType<ObjectResult>(result);
        Assert.Equal(403, objectResult.StatusCode);
    }

    [Fact]
    public async Task StartService_SendsCommandAndReturnsResult()
    {
        var (_, _, _, server) = await SeedFullStack();
        var cmdResult = new CommandResult
        {
            CommandId = "test",
            Success = true,
            Output = "started"
        };
        _commandResultStore
            .Setup(s => s.WaitAsync(It.IsAny<string>(), It.IsAny<TimeSpan>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(cmdResult.ToByteArray());

        var result = await _controller.StartService(
            server.Id, "nginx.service", CancellationToken.None);

        var ok = Assert.IsType<OkObjectResult>(result);
        Assert.NotNull(ok.Value);
        _commandPublisher.Verify(
            p => p.PublishCommandAsync(server.Id, It.IsAny<byte[]>(), It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task StopService_AgentService_ReturnsBadRequest()
    {
        var (_, _, _, server) = await SeedFullStack();
        var sampleBytes = BuildTelemetrySampleWithServices(
            new ServiceInfo { Name = "vezha-agent.service", IsAgent = true, Status = "running" });

        _liveViewPublisher
            .Setup(p => p.GetLatestSampleAsync(server.Id, It.IsAny<CancellationToken>()))
            .ReturnsAsync(sampleBytes);

        var result = await _controller.StopService(
            server.Id, "vezha-agent.service", CancellationToken.None);

        var badRequest = Assert.IsType<BadRequestObjectResult>(result);
        Assert.Contains("Cannot stop", badRequest.Value?.ToString());
    }

    [Fact]
    public async Task StopService_SendsCommandAndReturnsResult()
    {
        var (_, _, _, server) = await SeedFullStack();
        var sampleBytes = BuildTelemetrySampleWithServices(
            new ServiceInfo { Name = "nginx.service", IsAgent = false, Status = "running" });

        _liveViewPublisher
            .Setup(p => p.GetLatestSampleAsync(server.Id, It.IsAny<CancellationToken>()))
            .ReturnsAsync(sampleBytes);

        var cmdResult = new CommandResult
        {
            CommandId = "test",
            Success = true,
            Output = "stopped"
        };
        _commandResultStore
            .Setup(s => s.WaitAsync(It.IsAny<string>(), It.IsAny<TimeSpan>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(cmdResult.ToByteArray());

        var result = await _controller.StopService(
            server.Id, "nginx.service", CancellationToken.None);

        var ok = Assert.IsType<OkObjectResult>(result);
        Assert.NotNull(ok.Value);
    }

    [Fact]
    public async Task RestartService_SendsCommandAndReturnsResult()
    {
        var (_, _, _, server) = await SeedFullStack();
        var cmdResult = new CommandResult
        {
            CommandId = "test",
            Success = true,
            Output = "restarted"
        };
        _commandResultStore
            .Setup(s => s.WaitAsync(It.IsAny<string>(), It.IsAny<TimeSpan>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(cmdResult.ToByteArray());

        var result = await _controller.RestartService(
            server.Id, "nginx.service", CancellationToken.None);

        var ok = Assert.IsType<OkObjectResult>(result);
        Assert.NotNull(ok.Value);
    }

    [Fact]
    public async Task ServiceAction_NonAdmin_ReturnsForbid()
    {
        var (_, _, _, server) = await SeedFullStack();
        SetUser(isPlatformAdmin: false);

        // Create a different user (not the cluster owner)
        var otherUser = new User
        {
            Id = _userId,
            Email = "viewer@test.com",
            Name = "Viewer",
            PasswordHash = "hash",
            CustomerId = server.Cluster.Owner.CustomerId,
            CreatedAt = DateTime.UtcNow
        };
        // User is not cluster owner and has no grant, should get Forbid
        // Since _userId is the owner, we need to test with a user that is NOT the owner
        var nonOwnerId = Guid.NewGuid();
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, nonOwnerId.ToString()),
            new("is_platform_admin", "false")
        };
        var identity = new ClaimsIdentity(claims, "Test");
        _controller.ControllerContext = new ControllerContext
        {
            HttpContext = new DefaultHttpContext
            {
                User = new ClaimsPrincipal(identity)
            }
        };

        var result = await _controller.GetServices(server.Id, CancellationToken.None);

        Assert.IsType<ForbidResult>(result);
    }

    [Fact]
    public async Task ServiceAction_Timeout_Returns504()
    {
        var (_, _, _, server) = await SeedFullStack();
        _commandResultStore
            .Setup(s => s.WaitAsync(It.IsAny<string>(), It.IsAny<TimeSpan>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((byte[]?)null);

        var result = await _controller.StartService(
            server.Id, "nginx.service", CancellationToken.None);

        var objectResult = Assert.IsType<ObjectResult>(result);
        Assert.Equal(504, objectResult.StatusCode);
    }

    [Fact]
    public async Task GetServices_ServerNotFound_ReturnsNotFound()
    {
        var result = await _controller.GetServices(
            Guid.NewGuid(), CancellationToken.None);

        Assert.IsType<NotFoundResult>(result);
    }
}
