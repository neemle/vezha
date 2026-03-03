using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Vezha.BusinessApi.Controllers;
using Vezha.BusinessApi.Dtos;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Xunit;

namespace Vezha.UnitTests.Services;

public class NotificationsControllerTests
{
    private readonly NotificationsController _controller;
    private readonly TestDbContext _db;
    private readonly Guid _userId = Guid.NewGuid();

    public NotificationsControllerTests()
    {
        var options = new DbContextOptionsBuilder<TestDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        _db = new TestDbContext(options);
        _controller = new NotificationsController(_db);
        SetUser(_userId);
    }

    private void SetUser(Guid userId)
    {
        var claims = new[] { new Claim(ClaimTypes.NameIdentifier, userId.ToString()) };
        var identity = new ClaimsIdentity(claims, "Test");
        _controller.ControllerContext = new ControllerContext
        {
            HttpContext = new DefaultHttpContext { User = new ClaimsPrincipal(identity) }
        };
    }

    [Fact]
    public async Task GetChannels_ReturnsEmptyList_WhenNoChannels()
    {
        var result = await _controller.GetChannels(CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var channels = Assert.IsType<List<NotificationChannelResponse>>(okResult.Value);
        Assert.Empty(channels);
    }

    [Fact]
    public async Task GetChannels_ReturnsOnlyUserChannels()
    {
        _db.NotificationChannels.AddRange(
            new NotificationChannel
            {
                Id = Guid.NewGuid(), UserId = _userId,
                Type = NotificationChannelType.Email, ConfigJson = "{\"email\":\"a@b.com\"}",
                Verified = true
            },
            new NotificationChannel
            {
                Id = Guid.NewGuid(), UserId = Guid.NewGuid(),
                Type = NotificationChannelType.Telegram, ConfigJson = null,
                Verified = false
            }
        );
        await _db.SaveChangesAsync();

        var result = await _controller.GetChannels(CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var channels = Assert.IsType<List<NotificationChannelResponse>>(okResult.Value);
        Assert.Single(channels);
        Assert.Equal("Email", channels[0].Type);
    }

    [Fact]
    public async Task CreateChannel_WithInvalidType_ReturnsBadRequest()
    {
        var request = new CreateNotificationChannelRequest("InvalidType", null);

        var result = await _controller.CreateChannel(request, CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result.Result);
    }

    [Fact]
    public async Task CreateChannel_EmailType_AutoVerified()
    {
        var request = new CreateNotificationChannelRequest("Email", "{\"email\":\"test@example.com\"}");

        var result = await _controller.CreateChannel(request, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var channel = Assert.IsType<NotificationChannelResponse>(okResult.Value);
        Assert.Equal("Email", channel.Type);
        Assert.True(channel.Verified);
        Assert.Equal(_userId, channel.UserId);
    }

    [Fact]
    public async Task CreateChannel_TelegramType_NotAutoVerified()
    {
        var request = new CreateNotificationChannelRequest("Telegram", null);

        var result = await _controller.CreateChannel(request, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var channel = Assert.IsType<NotificationChannelResponse>(okResult.Value);
        Assert.Equal("Telegram", channel.Type);
        Assert.False(channel.Verified);
    }

    [Fact]
    public async Task DeleteChannel_ReturnsNotFound_WhenNotExists()
    {
        var result = await _controller.DeleteChannel(Guid.NewGuid(), CancellationToken.None);

        Assert.IsType<NotFoundResult>(result);
    }

    [Fact]
    public async Task DeleteChannel_ReturnsNotFound_WhenBelongsToOtherUser()
    {
        var channelId = Guid.NewGuid();
        _db.NotificationChannels.Add(new NotificationChannel
        {
            Id = channelId, UserId = Guid.NewGuid(),
            Type = NotificationChannelType.Email, Verified = true
        });
        await _db.SaveChangesAsync();

        var result = await _controller.DeleteChannel(channelId, CancellationToken.None);

        Assert.IsType<NotFoundResult>(result);
    }

    [Fact]
    public async Task DeleteChannel_RemovesOwnChannel()
    {
        var channelId = Guid.NewGuid();
        _db.NotificationChannels.Add(new NotificationChannel
        {
            Id = channelId, UserId = _userId,
            Type = NotificationChannelType.Email, Verified = true
        });
        await _db.SaveChangesAsync();

        var result = await _controller.DeleteChannel(channelId, CancellationToken.None);

        Assert.IsType<NoContentResult>(result);
        Assert.Null(await _db.NotificationChannels.FindAsync(channelId));
    }

    [Fact]
    public async Task GenerateTelegramLink_ReturnsTokenAndExpiry()
    {
        var result = await _controller.GenerateTelegramLink(CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var link = Assert.IsType<TelegramLinkResponse>(okResult.Value);
        Assert.NotEmpty(link.Token);
        Assert.True(link.ExpiresAt > DateTime.UtcNow);
        Assert.True(link.ExpiresAt <= DateTime.UtcNow.AddMinutes(11));
    }

    [Fact]
    public async Task UpdateDisplayName_SetsName()
    {
        var channelId = Guid.NewGuid();
        _db.NotificationChannels.Add(new NotificationChannel
        {
            Id = channelId, UserId = _userId,
            Type = NotificationChannelType.Telegram, Verified = true
        });
        await _db.SaveChangesAsync();

        var request = new UpdateChannelDisplayNameRequest("My TG");
        var result = await _controller.UpdateDisplayName(channelId, request, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var channel = Assert.IsType<NotificationChannelResponse>(okResult.Value);
        Assert.Equal("My TG", channel.DisplayName);
    }

    [Fact]
    public async Task UpdateDisplayName_NotFound_WhenWrongUser()
    {
        var channelId = Guid.NewGuid();
        _db.NotificationChannels.Add(new NotificationChannel
        {
            Id = channelId, UserId = Guid.NewGuid(),
            Type = NotificationChannelType.Telegram, Verified = true
        });
        await _db.SaveChangesAsync();

        var request = new UpdateChannelDisplayNameRequest("Alias");
        var result = await _controller.UpdateDisplayName(channelId, request, CancellationToken.None);

        Assert.IsType<NotFoundResult>(result.Result);
    }

    [Fact]
    public async Task GenerateTelegramLink_PersistsToken()
    {
        var result = await _controller.GenerateTelegramLink(CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var link = Assert.IsType<TelegramLinkResponse>(okResult.Value);

        var stored = await _db.TelegramLinkTokens.FirstOrDefaultAsync(t => t.Token == link.Token);
        Assert.NotNull(stored);
        Assert.Equal(_userId, stored.UserId);
    }
}
