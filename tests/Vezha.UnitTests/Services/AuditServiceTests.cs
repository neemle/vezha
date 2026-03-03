using FluentAssertions;
using Moq;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Vezha.Domain.Messages;
using Vezha.Infrastructure.Services;
using Xunit;

namespace Vezha.UnitTests.Services;

public class AuditServiceTests
{
    private readonly Mock<IEventBus> _mockEventBus;
    private readonly AuditService _sut;

    public AuditServiceTests()
    {
        _mockEventBus = new Mock<IEventBus>();
        _sut = new AuditService(_mockEventBus.Object);
    }

    [Fact]
    public async Task AppendAsync_PublishesAuditAppendMessage()
    {
        // Arrange
        var clusterId = Guid.NewGuid();

        _mockEventBus
            .Setup(p => p.PublishAsync(
                It.IsAny<AuditAppend>(),
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        // Act
        await _sut.AppendAsync(
            clusterId,
            ActorType.User,
            "user-123",
            AuditAction.Enroll,
            "Server",
            "server-456",
            "{\"key\":\"value\"}",
            "192.168.1.1");

        // Assert
        _mockEventBus.Verify(p => p.PublishAsync(
            It.IsAny<AuditAppend>(),
            It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task AppendAsync_IncludesCorrectFields()
    {
        // Arrange
        var clusterId = Guid.NewGuid();
        AuditAppend? capturedMessage = null;

        _mockEventBus
            .Setup(p => p.PublishAsync(
                It.IsAny<AuditAppend>(),
                It.IsAny<CancellationToken>()))
            .Callback<AuditAppend, CancellationToken>((msg, ct) => capturedMessage = msg)
            .Returns(Task.CompletedTask);

        // Act
        await _sut.AppendAsync(
            clusterId,
            ActorType.System,
            "system-agent",
            AuditAction.Join,
            "Cluster",
            "cluster-789",
            "{\"reason\":\"auto-join\"}",
            "10.0.0.1");

        // Assert
        capturedMessage.Should().NotBeNull();
        capturedMessage!.ClusterId.Should().Be(clusterId);
        capturedMessage.ActorType.Should().Be("System");
        capturedMessage.ActorId.Should().Be("system-agent");
        capturedMessage.Action.Should().Be("Join");
        capturedMessage.ResourceType.Should().Be("Cluster");
        capturedMessage.ResourceId.Should().Be("cluster-789");
        capturedMessage.MetadataJson.Should().Be("{\"reason\":\"auto-join\"}");
        capturedMessage.Ip.Should().Be("10.0.0.1");
        capturedMessage.Timestamp.Should().BeCloseTo(DateTime.UtcNow, TimeSpan.FromSeconds(5));
    }
}
