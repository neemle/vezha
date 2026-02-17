using System.Text.Json;
using MassTransit;
using Microsoft.Extensions.Logging;
using Moq;
using Vezha.Domain.Entities;
using Vezha.Domain.Interfaces;
using Vezha.Domain.Messages;
using Vezha.Infrastructure.Data;
using Vezha.Notifications.Consumers;
using Vezha.UnitTests.Helpers;
using Xunit;

namespace Vezha.UnitTests.Services;

public class NotificationConsumerTests
{
    private readonly BusinessDbContext _db;
    private readonly Mock<IEmailSender> _mockEmailSender;
    private readonly Mock<ITelegramSender> _mockTelegramSender;
    private readonly Mock<IPublishEndpoint> _mockPublish;
    private readonly NotificationRequestConsumer _consumer;

    public NotificationConsumerTests()
    {
        var (scopeFactory, db) = TestDbContextHelper.CreateScopeFactory();
        _db = db;
        _mockEmailSender = new Mock<IEmailSender>();
        _mockTelegramSender = new Mock<ITelegramSender>();
        _mockPublish = new Mock<IPublishEndpoint>();

        _consumer = new NotificationRequestConsumer(
            _mockEmailSender.Object,
            _mockTelegramSender.Object,
            scopeFactory.Object,
            _mockPublish.Object,
            Mock.Of<ILogger<NotificationRequestConsumer>>());
    }

    private static Mock<ConsumeContext<NotificationRequest>> CreateConsumeContext(NotificationRequest message)
    {
        var mockContext = new Mock<ConsumeContext<NotificationRequest>>();
        mockContext.Setup(c => c.Message).Returns(message);
        mockContext.Setup(c => c.CancellationToken).Returns(CancellationToken.None);
        return mockContext;
    }

    [Fact]
    public async Task Consume_EmailChannel_CallsEmailSender()
    {
        var userId = Guid.NewGuid();
        _db.Users.Add(new User
        {
            Id = userId,
            Email = "test@example.com",
            PasswordHash = "hash",
            Name = "Test User",
            CreatedAt = DateTime.UtcNow,
            UpdatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        var notificationId = Guid.NewGuid();
        var message = new NotificationRequest(
            notificationId, userId, "Email",
            "Alert: CPU High", "Server cpu at 95%",
            null, DateTime.UtcNow);

        var context = CreateConsumeContext(message);

        await _consumer.Consume(context.Object);

        _mockEmailSender.Verify(
            e => e.SendAsync(
                "test@example.com",
                "Alert: CPU High",
                "Server cpu at 95%",
                It.IsAny<CancellationToken>()),
            Times.Once);

        _mockPublish.Verify(
            p => p.Publish(
                It.Is<NotificationResult>(r =>
                    r.NotificationId == notificationId &&
                    r.Success == true &&
                    r.Error == null),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task Consume_TelegramChannel_CallsTelegramSender()
    {
        var userId = Guid.NewGuid();
        var notificationId = Guid.NewGuid();
        var configJson = JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["chat_id"] = 123456789L
        });

        var message = new NotificationRequest(
            notificationId, userId, "Telegram",
            "Alert: Disk Full", "Server disk at 98%",
            configJson, DateTime.UtcNow);

        var context = CreateConsumeContext(message);

        await _consumer.Consume(context.Object);

        _mockTelegramSender.Verify(
            t => t.SendAsync(
                123456789L,
                It.Is<string>(s =>
                    s.Contains("Alert: Disk Full") &&
                    s.Contains("Server disk at 98%")),
                It.IsAny<CancellationToken>()),
            Times.Once);

        _mockPublish.Verify(
            p => p.Publish(
                It.Is<NotificationResult>(r =>
                    r.NotificationId == notificationId &&
                    r.Success == true),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task Consume_PublishesNotificationResult()
    {
        var userId = Guid.NewGuid();
        _db.Users.Add(new User
        {
            Id = userId,
            Email = "result@example.com",
            PasswordHash = "hash",
            Name = "Result User",
            CreatedAt = DateTime.UtcNow,
            UpdatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        var notificationId = Guid.NewGuid();
        var message = new NotificationRequest(
            notificationId, userId, "Email",
            "Subject", "Body",
            null, DateTime.UtcNow);

        var context = CreateConsumeContext(message);

        await _consumer.Consume(context.Object);

        _mockPublish.Verify(
            p => p.Publish(
                It.Is<NotificationResult>(r =>
                    r.NotificationId == notificationId &&
                    r.Success == true &&
                    r.Error == null),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task Consume_UnknownChannelType_HandledGracefully()
    {
        var userId = Guid.NewGuid();
        var notificationId = Guid.NewGuid();

        var message = new NotificationRequest(
            notificationId, userId, "Slack",
            "Subject", "Body",
            null, DateTime.UtcNow);

        var context = CreateConsumeContext(message);

        await _consumer.Consume(context.Object);

        // Should not call any sender
        _mockEmailSender.Verify(
            e => e.SendAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()),
            Times.Never);
        _mockTelegramSender.Verify(
            t => t.SendAsync(It.IsAny<long>(), It.IsAny<string>(), It.IsAny<CancellationToken>()),
            Times.Never);

        // Should still publish a result (success = false since the TryParse fails and
        // no sending happens, so success stays false)
        _mockPublish.Verify(
            p => p.Publish(
                It.Is<NotificationResult>(r =>
                    r.NotificationId == notificationId &&
                    r.Success == false),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }
}
