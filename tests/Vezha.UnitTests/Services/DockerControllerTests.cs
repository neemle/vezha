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

public class DockerControllerTests
{
    private readonly DockerController _controller;
    private readonly TestDbContext _db;
    private readonly Mock<ILiveViewPublisher> _liveViewPublisher;
    private readonly Mock<ICommandPublisher> _commandPublisher;
    private readonly Mock<ICommandResultStore> _commandResultStore;
    private readonly Guid _userId = Guid.NewGuid();

    public DockerControllerTests()
    {
        var options = new DbContextOptionsBuilder<TestDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        _db = new TestDbContext(options);
        _liveViewPublisher = new Mock<ILiveViewPublisher>();
        _commandPublisher = new Mock<ICommandPublisher>();
        _commandResultStore = new Mock<ICommandResultStore>();

        _controller = new DockerController(
            _db,
            _liveViewPublisher.Object,
            _commandPublisher.Object,
            _commandResultStore.Object,
            Mock.Of<IAuditService>(),
            Mock.Of<Microsoft.Extensions.Logging.ILogger<DockerController>>());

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
        LicenseLevel level = LicenseLevel.Total)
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

    private static byte[] BuildTelemetrySampleWithContainers(params ContainerInfo[] containers)
    {
        var sample = new TelemetrySample
        {
            ServerId = Guid.NewGuid().ToString(),
            Seq = 1
        };
        sample.Containers.AddRange(containers);
        return sample.ToByteArray();
    }

    [Fact]
    public async Task GetContainers_ReturnsContainersFromLatestTelemetry()
    {
        var (_, _, _, server) = await SeedFullStack();
        var sampleBytes = BuildTelemetrySampleWithContainers(
            new ContainerInfo
            {
                ContainerId = "abc123def456",
                Name = "web",
                Image = "nginx:latest",
                State = ContainerState.Running,
                Status = "Up 2 hours"
            },
            new ContainerInfo
            {
                ContainerId = "def789abc012",
                Name = "db",
                Image = "postgres:16",
                State = ContainerState.Running,
                Status = "Up 3 hours"
            });

        _liveViewPublisher
            .Setup(p => p.GetLatestSampleAsync(server.Id, It.IsAny<CancellationToken>()))
            .ReturnsAsync(sampleBytes);

        var result = await _controller.GetContainers(server.Id, CancellationToken.None);

        var ok = Assert.IsType<OkObjectResult>(result);
        var containers = ok.Value as Array;
        Assert.NotNull(containers);
        Assert.Equal(2, containers.Length);
    }

    [Fact]
    public async Task GetContainers_NoTelemetry_ReturnsEmptyArray()
    {
        var (_, _, _, server) = await SeedFullStack();
        _liveViewPublisher
            .Setup(p => p.GetLatestSampleAsync(server.Id, It.IsAny<CancellationToken>()))
            .ReturnsAsync((byte[]?)null);

        var result = await _controller.GetContainers(server.Id, CancellationToken.None);

        var ok = Assert.IsType<OkObjectResult>(result);
        var containers = ok.Value as Array;
        Assert.NotNull(containers);
        Assert.Empty(containers);
    }

    [Fact]
    public async Task GetContainers_NoTotalLicense_Returns403()
    {
        var (_, _, _, server) = await SeedFullStack(LicenseLevel.Level720);

        var result = await _controller.GetContainers(server.Id, CancellationToken.None);

        var objectResult = Assert.IsType<ObjectResult>(result);
        Assert.Equal(403, objectResult.StatusCode);
    }

    [Fact]
    public async Task StartContainer_SendsCommandAndReturnsResult()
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

        var result = await _controller.StartContainer(
            server.Id, "abc123def456", CancellationToken.None);

        var ok = Assert.IsType<OkObjectResult>(result);
        Assert.NotNull(ok.Value);
        _commandPublisher.Verify(
            p => p.PublishCommandAsync(server.Id, It.IsAny<byte[]>(), It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task StopContainer_SendsCommandAndReturnsResult()
    {
        var (_, _, _, server) = await SeedFullStack();
        var cmdResult = new CommandResult
        {
            CommandId = "test",
            Success = true,
            Output = "stopped"
        };
        _commandResultStore
            .Setup(s => s.WaitAsync(It.IsAny<string>(), It.IsAny<TimeSpan>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(cmdResult.ToByteArray());

        var result = await _controller.StopContainer(
            server.Id, "abc123def456", CancellationToken.None);

        var ok = Assert.IsType<OkObjectResult>(result);
        Assert.NotNull(ok.Value);
    }

    [Fact]
    public async Task RestartContainer_SendsCommandAndReturnsResult()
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

        var result = await _controller.RestartContainer(
            server.Id, "abc123def456", CancellationToken.None);

        var ok = Assert.IsType<OkObjectResult>(result);
        Assert.NotNull(ok.Value);
    }

    [Fact]
    public async Task GetLogs_ReturnsLogOutput()
    {
        var (_, _, _, server) = await SeedFullStack();
        var cmdResult = new CommandResult
        {
            CommandId = "test",
            Success = true,
            Output = "line1\nline2\nline3"
        };
        _commandResultStore
            .Setup(s => s.WaitAsync(It.IsAny<string>(), It.IsAny<TimeSpan>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(cmdResult.ToByteArray());

        var result = await _controller.GetContainerLogs(
            server.Id, "abc123def456", 100, CancellationToken.None);

        var ok = Assert.IsType<OkObjectResult>(result);
        Assert.NotNull(ok.Value);
    }

    [Fact]
    public async Task ImagePrune_ReturnsResult()
    {
        var (_, _, _, server) = await SeedFullStack();
        var cmdResult = new CommandResult
        {
            CommandId = "test",
            Success = true,
            Output = "{\"ImagesDeleted\":[], \"SpaceReclaimed\":0}"
        };
        _commandResultStore
            .Setup(s => s.WaitAsync(It.IsAny<string>(), It.IsAny<TimeSpan>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(cmdResult.ToByteArray());

        var result = await _controller.PruneImages(
            server.Id, CancellationToken.None);

        var ok = Assert.IsType<OkObjectResult>(result);
        Assert.NotNull(ok.Value);
    }

    [Fact]
    public async Task ContainerAction_NonAdmin_ReturnsForbid()
    {
        var (_, _, _, server) = await SeedFullStack();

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

        var result = await _controller.GetContainers(server.Id, CancellationToken.None);

        Assert.IsType<ForbidResult>(result);
    }

    [Fact]
    public async Task ContainerAction_Timeout_Returns504()
    {
        var (_, _, _, server) = await SeedFullStack();
        _commandResultStore
            .Setup(s => s.WaitAsync(It.IsAny<string>(), It.IsAny<TimeSpan>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((byte[]?)null);

        var result = await _controller.StartContainer(
            server.Id, "abc123def456", CancellationToken.None);

        var objectResult = Assert.IsType<ObjectResult>(result);
        Assert.Equal(504, objectResult.StatusCode);
    }

    [Fact]
    public async Task ContainerAction_InvalidId_ReturnsBadRequest()
    {
        var (_, _, _, server) = await SeedFullStack();

        var result = await _controller.StartContainer(
            server.Id, "INVALID!@#", CancellationToken.None);

        var badRequest = Assert.IsType<BadRequestObjectResult>(result);
        Assert.Contains("Invalid", badRequest.Value?.ToString());
    }

    [Fact]
    public async Task GetContainers_ServerNotFound_ReturnsNotFound()
    {
        var result = await _controller.GetContainers(
            Guid.NewGuid(), CancellationToken.None);

        Assert.IsType<NotFoundResult>(result);
    }

    [Fact]
    public async Task ContainerAction_Level360License_Returns403()
    {
        var (_, _, _, server) = await SeedFullStack(LicenseLevel.Level360);

        var result = await _controller.StartContainer(
            server.Id, "abc123def456", CancellationToken.None);

        var objectResult = Assert.IsType<ObjectResult>(result);
        Assert.Equal(403, objectResult.StatusCode);
    }
}
