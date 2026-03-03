using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.DependencyInjection;
using Vezha.BusinessApi.Dtos;
using Vezha.Domain.Entities;
using Vezha.Infrastructure.Data;
using Vezha.IntegrationTests.Fixtures;
using Xunit;

namespace Vezha.IntegrationTests.Api;

public class NotificationsControllerTests : IClassFixture<VezhaWebApplicationFactory>
{
    private readonly VezhaWebApplicationFactory _factory;

    public NotificationsControllerTests(VezhaWebApplicationFactory factory)
    {
        _factory = factory;
    }

    /// <summary>
    /// Creates an authenticated client with a unique user. Seeds the User entity
    /// in the database so FK constraints are satisfied when creating notification channels.
    /// </summary>
    private async Task<(HttpClient Client, Guid UserId)> CreateAuthClientWithIdAsync()
    {
        var userId = Guid.NewGuid();
        var email = $"notif-test-{userId:N}@test.com";

        // Seed User entity to satisfy FK constraint on NotificationChannel.UserId
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();
        var customerId = Guid.NewGuid();
        db.Customers.Add(new Customer
        {
            Id = customerId,
            Name = $"NotifCustomer-{customerId:N}",
            LicenseLevel = Domain.Enums.LicenseLevel.Total,
            LicenseExpiresAt = DateTime.UtcNow.AddYears(1),
            CreatedAt = DateTime.UtcNow
        });
        db.Users.Add(new User
        {
            Id = userId,
            Email = email,
            Name = "Test User",
            PasswordHash = "hash",
            CustomerId = customerId,
            UpdatedAt = DateTime.UtcNow,
            CreatedAt = DateTime.UtcNow
        });
        await db.SaveChangesAsync();

        var client = _factory.CreateAuthenticatedClient(userId, email);
        return (client, userId);
    }

    [Fact]
    public async Task CreateEmailChannel_AutoVerified()
    {
        var (client, userId) = await CreateAuthClientWithIdAsync();
        var request = new CreateNotificationChannelRequest(
            Type: "Email",
            ConfigJson: "{\"address\":\"user@example.com\"}"
        );

        var response = await client.PostAsJsonAsync("/api/notifications/channels", request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var channel = await response.Content.ReadFromJsonAsync<NotificationChannelResponse>();
        Assert.NotNull(channel);
        Assert.NotEqual(Guid.Empty, channel.Id);
        Assert.Equal(userId, channel.UserId);
        Assert.Equal("Email", channel.Type);
        Assert.True(channel.Verified);
        Assert.Equal("{\"address\":\"user@example.com\"}", channel.ConfigJson);
    }

    [Fact]
    public async Task CreateTelegramChannel_NotVerified()
    {
        var (client, userId) = await CreateAuthClientWithIdAsync();
        var request = new CreateNotificationChannelRequest(
            Type: "Telegram",
            ConfigJson: "{\"chat_id\":\"123456\"}"
        );

        var response = await client.PostAsJsonAsync("/api/notifications/channels", request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var channel = await response.Content.ReadFromJsonAsync<NotificationChannelResponse>();
        Assert.NotNull(channel);
        Assert.NotEqual(Guid.Empty, channel.Id);
        Assert.Equal(userId, channel.UserId);
        Assert.Equal("Telegram", channel.Type);
        Assert.False(channel.Verified);
    }

    [Fact]
    public async Task ListChannels_ReturnsUserChannels()
    {
        var (client, userId) = await CreateAuthClientWithIdAsync();

        // Create two channels for this user
        var emailRequest = new CreateNotificationChannelRequest("Email", "{\"address\":\"a@b.com\"}");
        var telegramRequest = new CreateNotificationChannelRequest("Telegram", null);

        var emailResp = await client.PostAsJsonAsync("/api/notifications/channels", emailRequest);
        Assert.Equal(HttpStatusCode.OK, emailResp.StatusCode);
        var emailChannel = await emailResp.Content.ReadFromJsonAsync<NotificationChannelResponse>();
        Assert.NotNull(emailChannel);

        var telegramResp = await client.PostAsJsonAsync("/api/notifications/channels", telegramRequest);
        Assert.Equal(HttpStatusCode.OK, telegramResp.StatusCode);
        var telegramChannel = await telegramResp.Content.ReadFromJsonAsync<NotificationChannelResponse>();
        Assert.NotNull(telegramChannel);

        // List channels
        var response = await client.GetAsync("/api/notifications/channels");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var channels = await response.Content.ReadFromJsonAsync<List<NotificationChannelResponse>>();
        Assert.NotNull(channels);
        Assert.True(channels.Count >= 2);

        // Both created channels should be present
        Assert.Contains(channels, c => c.Id == emailChannel.Id);
        Assert.Contains(channels, c => c.Id == telegramChannel.Id);

        // All channels should belong to this user
        foreach (var ch in channels)
        {
            Assert.Equal(userId, ch.UserId);
        }
    }

    [Fact]
    public async Task DeleteChannel_RemovesChannel()
    {
        var (client, _) = await CreateAuthClientWithIdAsync();

        // Create a channel
        var request = new CreateNotificationChannelRequest("Email", "{\"address\":\"del@test.com\"}");
        var createResponse = await client.PostAsJsonAsync("/api/notifications/channels", request);
        Assert.Equal(HttpStatusCode.OK, createResponse.StatusCode);
        var created = await createResponse.Content.ReadFromJsonAsync<NotificationChannelResponse>();
        Assert.NotNull(created);

        // Delete it
        var deleteResponse = await client.DeleteAsync($"/api/notifications/channels/{created.Id}");
        Assert.Equal(HttpStatusCode.NoContent, deleteResponse.StatusCode);

        // Verify it no longer appears in the list
        var listResponse = await client.GetAsync("/api/notifications/channels");
        Assert.Equal(HttpStatusCode.OK, listResponse.StatusCode);
        var channels = await listResponse.Content.ReadFromJsonAsync<List<NotificationChannelResponse>>();
        Assert.NotNull(channels);
        Assert.DoesNotContain(channels, c => c.Id == created.Id);
    }

    [Fact]
    public async Task GenerateTelegramLink_ReturnsToken()
    {
        var (client, _) = await CreateAuthClientWithIdAsync();

        var response = await client.PostAsync("/api/notifications/telegram/link", null);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var link = await response.Content.ReadFromJsonAsync<TelegramLinkResponse>();
        Assert.NotNull(link);
        Assert.False(string.IsNullOrWhiteSpace(link.Token));
        Assert.Equal(32, link.Token.Length); // 16 bytes -> 32 hex characters
        Assert.True(link.ExpiresAt > DateTime.UtcNow);
    }
}
