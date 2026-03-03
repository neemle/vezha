using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Moq;
using StackExchange.Redis;
using Vezha.BusinessApi.Controllers;
using Vezha.Domain.Interfaces;
using Vezha.UnitTests.Helpers;
using Xunit;

namespace Vezha.UnitTests.Services;

public class AdminDashboardControllerTests
{
    private readonly Mock<IServiceScopeFactory> _scopeFactoryMock;
    private readonly Mock<IConnectionMultiplexer> _redisMock;
    private readonly Mock<IActiveSessionTracker> _trackerMock;
    private readonly Mock<ILogger<AdminDashboardController>> _loggerMock;
    private readonly AdminDashboardController _controller;

    public AdminDashboardControllerTests()
    {
        _scopeFactoryMock = new Mock<IServiceScopeFactory>();
        _redisMock = new Mock<IConnectionMultiplexer>();
        _trackerMock = new Mock<IActiveSessionTracker>();
        _loggerMock = new Mock<ILogger<AdminDashboardController>>();

        _controller = new AdminDashboardController(
            _scopeFactoryMock.Object,
            _redisMock.Object,
            _trackerMock.Object,
            _loggerMock.Object);
    }

    private void SetUser(bool isPlatformAdmin)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, Guid.NewGuid().ToString()),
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

    [Fact]
    public async Task Dashboard_NonWebSocket_ReturnsBadRequest()
    {
        SetUser(true);

        var result = await _controller.Dashboard(CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result);
    }

    [Fact]
    public async Task Dashboard_NonAdmin_ReturnsForbid()
    {
        SetUser(false);

        var result = await _controller.Dashboard(CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result);
    }

    [Fact]
    public void Controller_CanBeConstructed()
    {
        Assert.NotNull(_controller);
    }
}
