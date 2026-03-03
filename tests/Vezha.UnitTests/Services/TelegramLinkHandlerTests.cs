using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Moq;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Vezha.Notifications.Services;
using Vezha.UnitTests.Helpers;
using Xunit;

namespace Vezha.UnitTests.Services;

public class TelegramLinkHandlerTests
{
    private readonly Infrastructure.Data.BusinessDbContext _db;
    private readonly TelegramLinkHandler _handler;

    public TelegramLinkHandlerTests()
    {
        _db = TestDbContextHelper.CreateInMemoryContext();

        var scopeFactory = new Mock<IServiceScopeFactory>();
        var scope = new Mock<IServiceScope>();
        var serviceProvider = new Mock<IServiceProvider>();

        serviceProvider.Setup(sp => sp.GetService(typeof(IBusinessDbContext))).Returns(_db);
        scope.Setup(s => s.ServiceProvider).Returns(serviceProvider.Object);
        scopeFactory.Setup(f => f.CreateScope()).Returns(scope.Object);

        var logger = new Mock<ILogger<TelegramLinkHandler>>();
        _handler = new TelegramLinkHandler(scopeFactory.Object, logger.Object);
    }

    [Fact]
    public async Task NoMessageProperty_ReturnsFalse()
    {
        var payload = JsonSerializer.Deserialize<JsonElement>("{}");
        var result = await _handler.HandleUpdateAsync(payload, CancellationToken.None);
        Assert.False(result);
    }

    [Fact]
    public async Task NoTextProperty_ReturnsFalse()
    {
        var json = """{"message": {"chat": {"id": 12345}}}""";
        var payload = JsonSerializer.Deserialize<JsonElement>(json);
        var result = await _handler.HandleUpdateAsync(payload, CancellationToken.None);
        Assert.False(result);
    }

    [Fact]
    public async Task NoChatProperty_ReturnsFalse()
    {
        var json = """{"message": {"text": "hello"}}""";
        var payload = JsonSerializer.Deserialize<JsonElement>(json);
        var result = await _handler.HandleUpdateAsync(payload, CancellationToken.None);
        Assert.False(result);
    }

    [Fact]
    public async Task NotLinkCommand_ReturnsFalse()
    {
        var json = """{"message": {"text": "hello world", "chat": {"id": 12345}}}""";
        var payload = JsonSerializer.Deserialize<JsonElement>(json);
        var result = await _handler.HandleUpdateAsync(payload, CancellationToken.None);
        Assert.False(result);

        Assert.Empty(_db.NotificationChannels.ToList());
    }

    [Fact]
    public async Task InvalidToken_ReturnsFalse()
    {
        var json = """{"message": {"text": "/link invalid-token-xyz", "chat": {"id": 12345}}}""";
        var payload = JsonSerializer.Deserialize<JsonElement>(json);
        var result = await _handler.HandleUpdateAsync(payload, CancellationToken.None);
        Assert.False(result);

        Assert.Empty(_db.NotificationChannels.ToList());
    }

    [Fact]
    public async Task ValidToken_NewChannel_CreatesChannel()
    {
        var userId = Guid.NewGuid();
        _db.Users.Add(new User
        {
            Id = userId,
            Email = "test@test.com",
            PasswordHash = "hash",
            Name = "Test User",
            CreatedAt = DateTime.UtcNow,
            UpdatedAt = DateTime.UtcNow
        });

        var token = "valid-link-token-abc";
        _db.TelegramLinkTokens.Add(new TelegramLinkToken
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            Token = token,
            ExpiresAt = DateTime.UtcNow.AddHours(1),
            UsedAt = null
        });
        _db.SaveChanges();

        var json = "{\"message\": {\"text\": \"/link " + token + "\", \"chat\": {\"id\": 98765}}}";
        var payload = JsonSerializer.Deserialize<JsonElement>(json);
        var result = await _handler.HandleUpdateAsync(payload, CancellationToken.None);
        Assert.True(result);

        var channel = _db.NotificationChannels.FirstOrDefault(c => c.UserId == userId);
        Assert.NotNull(channel);
        Assert.Equal(NotificationChannelType.Telegram, channel.Type);
        Assert.True(channel.Verified);
        Assert.Contains("98765", channel.ConfigJson!);

        var usedToken = _db.TelegramLinkTokens.FirstOrDefault(t => t.Token == token);
        Assert.NotNull(usedToken);
        Assert.NotNull(usedToken.UsedAt);
    }

    [Fact]
    public async Task ValidToken_ExistingChannel_CreatesSecondChannel()
    {
        var userId = Guid.NewGuid();
        _db.Users.Add(new User
        {
            Id = userId,
            Email = "test@test.com",
            PasswordHash = "hash",
            Name = "Test User",
            CreatedAt = DateTime.UtcNow,
            UpdatedAt = DateTime.UtcNow
        });

        _db.NotificationChannels.Add(new NotificationChannel
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            Type = NotificationChannelType.Telegram,
            ConfigJson = JsonSerializer.Serialize(new { chat_id = 11111 }),
            Verified = false
        });

        var token = "update-link-token";
        _db.TelegramLinkTokens.Add(new TelegramLinkToken
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            Token = token,
            ExpiresAt = DateTime.UtcNow.AddHours(1),
            UsedAt = null
        });
        _db.SaveChanges();

        var json = "{\"message\": {\"text\": \"/link " + token + "\", \"chat\": {\"id\": 22222}}}";
        var payload = JsonSerializer.Deserialize<JsonElement>(json);
        var result = await _handler.HandleUpdateAsync(payload, CancellationToken.None);
        Assert.True(result);

        var channels = _db.NotificationChannels
            .Where(c => c.UserId == userId && c.Type == NotificationChannelType.Telegram)
            .ToList();
        Assert.Equal(2, channels.Count);
        var newChannel = channels.First(c => c.ConfigJson!.Contains("22222"));
        Assert.True(newChannel.Verified);
        var oldChannel = channels.First(c => c.ConfigJson!.Contains("11111"));
        Assert.False(oldChannel.Verified);
    }
}
