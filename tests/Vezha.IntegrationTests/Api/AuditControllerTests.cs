using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Infrastructure.Data;
using Vezha.IntegrationTests.Fixtures;
using Xunit;

namespace Vezha.IntegrationTests.Api;

public class AuditControllerTests : IClassFixture<VezhaWebApplicationFactory>
{
    private readonly VezhaWebApplicationFactory _factory;

    public AuditControllerTests(VezhaWebApplicationFactory factory)
    {
        _factory = factory;
    }

    private HttpClient CreateAuthClient(Guid? userId = null)
    {
        var id = userId ?? Guid.NewGuid();
        return _factory.CreateAuthenticatedClient(id, $"audit-test-{id:N}@test.com");
    }

    private async Task<(Guid OwnerId, Guid ClusterId)> SeedOwnerAndClusterAsync()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();

        var customer = new Customer
        {
            Id = Guid.NewGuid(),
            Name = $"AuditTestCustomer-{Guid.NewGuid():N}",
            LicenseLevel = LicenseLevel.Total,
            LicenseExpiresAt = DateTime.UtcNow.AddYears(1),
            CreatedAt = DateTime.UtcNow
        };
        db.Customers.Add(customer);

        var owner = new User
        {
            Id = Guid.NewGuid(),
            Email = $"audit-owner-{Guid.NewGuid():N}@test.com",
            PasswordHash = "not-a-real-hash",
            Name = $"AuditTestOwner-{Guid.NewGuid():N}",
            CustomerId = customer.Id,
            CreatedAt = DateTime.UtcNow,
            UpdatedAt = DateTime.UtcNow
        };
        db.Users.Add(owner);

        var cluster = new Cluster
        {
            Id = Guid.NewGuid(),
            OwnerId = owner.Id,
            Name = $"AuditTestCluster-{Guid.NewGuid():N}",
            OfflineThresholdSeconds = 60,
            CreatedAt = DateTime.UtcNow
        };
        db.Clusters.Add(cluster);

        db.ClusterAccessGrants.Add(new ClusterAccessGrant
        {
            Id = Guid.NewGuid(),
            ClusterId = cluster.Id,
            UserId = owner.Id,
            Role = ClusterRole.Owner,
            CreatedAt = DateTime.UtcNow
        });

        await db.SaveChangesAsync();
        return (owner.Id, cluster.Id);
    }

    private async Task SeedAuditLogsAsync(Guid clusterId, int count, DateTime? baseTime = null)
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();

        var time = baseTime ?? DateTime.UtcNow;

        for (var i = 0; i < count; i++)
        {
            db.AuditLogs.Add(new AuditLog
            {
                Id = Guid.NewGuid(),
                ClusterId = clusterId,
                ActorType = ActorType.User,
                ActorId = Guid.NewGuid().ToString(),
                Action = AuditAction.Connect,
                ResourceType = "Server",
                ResourceId = Guid.NewGuid().ToString(),
                MetadataJson = null,
                Ip = "127.0.0.1",
                CreatedAt = time.AddMinutes(-i)
            });
        }

        await db.SaveChangesAsync();
    }

    [Fact]
    public async Task ListByCluster_ReturnsAuditLogs()
    {
        var (ownerId, clusterId) = await SeedOwnerAndClusterAsync();
        await SeedAuditLogsAsync(clusterId, 3);

        var client = CreateAuthClient(ownerId);
        var response = await client.GetAsync($"/api/audit/cluster/{clusterId}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(3, json.GetProperty("total").GetInt32());
        Assert.Equal(1, json.GetProperty("page").GetInt32());
        Assert.Equal(50, json.GetProperty("pageSize").GetInt32());

        var items = json.GetProperty("items");
        Assert.Equal(3, items.GetArrayLength());

        // Verify items have expected fields
        var firstItem = items[0];
        Assert.True(firstItem.TryGetProperty("id", out _));
        Assert.True(firstItem.TryGetProperty("clusterId", out _));
        Assert.True(firstItem.TryGetProperty("actorType", out _));
        Assert.True(firstItem.TryGetProperty("action", out _));
        Assert.True(firstItem.TryGetProperty("resourceType", out _));
        Assert.Equal("Server", firstItem.GetProperty("resourceType").GetString());
    }

    [Fact]
    public async Task Pagination_WorksCorrectly()
    {
        var (ownerId, clusterId) = await SeedOwnerAndClusterAsync();
        await SeedAuditLogsAsync(clusterId, 5);

        var client = CreateAuthClient(ownerId);

        // Request page 2 with pageSize 2
        var response = await client.GetAsync($"/api/audit/cluster/{clusterId}?page=2&pageSize=2");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(5, json.GetProperty("total").GetInt32());
        Assert.Equal(2, json.GetProperty("page").GetInt32());
        Assert.Equal(2, json.GetProperty("pageSize").GetInt32());

        var items = json.GetProperty("items");
        Assert.Equal(2, items.GetArrayLength());
    }

    [Fact]
    public async Task DateFiltering_ReturnsFilteredResults()
    {
        var (ownerId, clusterId) = await SeedOwnerAndClusterAsync();

        // Seed logs at specific times
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();

        var now = DateTime.UtcNow;
        var oldTime = now.AddDays(-10);
        var recentTime = now.AddHours(-1);

        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            ClusterId = clusterId,
            ActorType = ActorType.User,
            ActorId = "user-old",
            Action = AuditAction.Disconnect,
            ResourceType = "Server",
            ResourceId = Guid.NewGuid().ToString(),
            CreatedAt = oldTime
        });

        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            ClusterId = clusterId,
            ActorType = ActorType.System,
            ActorId = "system-recent",
            Action = AuditAction.Connect,
            ResourceType = "Server",
            ResourceId = Guid.NewGuid().ToString(),
            CreatedAt = recentTime
        });

        await db.SaveChangesAsync();

        var client = CreateAuthClient(ownerId);

        // Filter to only get the recent log (from 2 hours ago to now)
        var from = now.AddHours(-2).ToString("o");
        var to = now.ToString("o");
        var response = await client.GetAsync($"/api/audit/cluster/{clusterId}?from={Uri.EscapeDataString(from)}&to={Uri.EscapeDataString(to)}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(1, json.GetProperty("total").GetInt32());

        var items = json.GetProperty("items");
        Assert.Equal(1, items.GetArrayLength());
        Assert.Equal("system-recent", items[0].GetProperty("actorId").GetString());
    }
}
