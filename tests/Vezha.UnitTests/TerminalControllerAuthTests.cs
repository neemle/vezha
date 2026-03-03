using Xunit;
using Moq;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using Vezha.BusinessApi.Controllers;
using Vezha.Domain.Interfaces;

namespace Vezha.UnitTests;

public class TerminalControllerAuthTests
{
    private readonly Mock<IBusinessDbContext> _dbContextMock;
    private readonly Mock<IRemoteSessionPublisher> _sessionPublisherMock;
    private readonly Mock<ICommandPublisher> _commandPublisherMock;
    private readonly Mock<IAuditService> _auditServiceMock;
    private readonly Mock<IActiveSessionTracker> _sessionTrackerMock;
    private readonly Mock<ILogger<TerminalController>> _loggerMock;
    private readonly TerminalController _controller;

    public TerminalControllerAuthTests()
    {
        _dbContextMock = new Mock<IBusinessDbContext>();
        _sessionPublisherMock = new Mock<IRemoteSessionPublisher>();
        _commandPublisherMock = new Mock<ICommandPublisher>();
        _auditServiceMock = new Mock<IAuditService>();
        _sessionTrackerMock = new Mock<IActiveSessionTracker>();
        _loggerMock = new Mock<ILogger<TerminalController>>();

        _controller = new TerminalController(
            _dbContextMock.Object,
            _sessionPublisherMock.Object,
            _commandPublisherMock.Object,
            _auditServiceMock.Object,
            _sessionTrackerMock.Object,
            _loggerMock.Object);
    }

    [Fact]
    public void Controller_can_be_constructed_with_dependencies()
    {
        Assert.NotNull(_controller);
    }

    [Fact]
    public async Task Non_websocket_request_returns_BadRequest()
    {
        // Arrange: set up a non-WebSocket HTTP context
        var httpContext = new DefaultHttpContext();
        _controller.ControllerContext = new ControllerContext
        {
            HttpContext = httpContext
        };

        // Act
        var result = await _controller.Terminal(Guid.NewGuid(), CancellationToken.None);

        // Assert
        Assert.IsType<BadRequestObjectResult>(result);
    }
}
