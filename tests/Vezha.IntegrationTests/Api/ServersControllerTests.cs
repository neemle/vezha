using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.DependencyInjection;
using Vezha.BusinessApi.Dtos;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Infrastructure.Data;
using Vezha.IntegrationTests.Fixtures;
using Xunit;

namespace Vezha.IntegrationTests.Api;

public class ServersControllerTests : IClassFixture<VezhaWebApplicationFactory>
{
    private readonly VezhaWebApplicationFactory _factory;

    public ServersControllerTests(VezhaWebApplicationFactory factory)
    {
        _factory = factory;
    }

    private HttpClient CreateAuthClient(Guid? userId = null)
    {
        var id = userId ?? Guid.NewGuid();
        return _factory.CreateAuthenticatedClient(id, $"srv-test-{id:N}@test.com");
    }

    private async Task<(Guid OwnerId, Guid ClusterId, Guid ServerId)> SeedServerAsync(string? serverName = null)
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();

        var ownerId = Guid.NewGuid();
        var customerId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        var serverId = Guid.NewGuid();

        db.Customers.Add(new Customer
        {
            Id = customerId,
            Name = $"Customer-{customerId:N}",
            LicenseLevel = LicenseLevel.Total,
            LicenseExpiresAt = DateTime.UtcNow.AddYears(1),
            CreatedAt = DateTime.UtcNow
        });

        db.Users.Add(new User
        {
            Id = ownerId,
            Email = $"srv-owner-{ownerId:N}@test.com",
            PasswordHash = "not-a-real-hash",
            Name = $"SrvOwner-{ownerId:N}",
            CustomerId = customerId,
            CreatedAt = DateTime.UtcNow,
            UpdatedAt = DateTime.UtcNow
        });

        db.Clusters.Add(new Cluster
        {
            Id = clusterId,
            OwnerId = ownerId,
            Name = $"Cluster-{clusterId:N}",
            OfflineThresholdSeconds = 60,
            CreatedAt = DateTime.UtcNow
        });

        db.Servers.Add(new Server
        {
            Id = serverId,
            ClusterId = clusterId,
            Name = serverName ?? $"Server-{serverId:N}",
            Hostname = $"host-{serverId:N}",
            Os = "linux",
            IngestMode = IngestMode.Active,
            CreatedAt = DateTime.UtcNow
        });

        await db.SaveChangesAsync();
        return (ownerId, clusterId, serverId);
    }

    private async Task<(Guid OwnerId, Guid ClusterId)> SeedClusterWithGrantAsync()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();

        var ownerId = Guid.NewGuid();
        var customerId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();

        db.Customers.Add(new Customer
        {
            Id = customerId,
            Name = $"Customer-{customerId:N}",
            LicenseLevel = LicenseLevel.Total,
            LicenseExpiresAt = DateTime.UtcNow.AddYears(1),
            CreatedAt = DateTime.UtcNow
        });

        db.Users.Add(new User
        {
            Id = ownerId,
            Email = $"srv-owner-{ownerId:N}@test.com",
            PasswordHash = "not-a-real-hash",
            Name = $"SrvOwner-{ownerId:N}",
            CustomerId = customerId,
            CreatedAt = DateTime.UtcNow,
            UpdatedAt = DateTime.UtcNow
        });

        db.Clusters.Add(new Cluster
        {
            Id = clusterId,
            OwnerId = ownerId,
            Name = $"Cluster-{clusterId:N}",
            OfflineThresholdSeconds = 60,
            CreatedAt = DateTime.UtcNow
        });

        db.ClusterAccessGrants.Add(new ClusterAccessGrant
        {
            Id = Guid.NewGuid(),
            ClusterId = clusterId,
            UserId = ownerId,
            Role = ClusterRole.Owner,
            CreatedAt = DateTime.UtcNow
        });

        await db.SaveChangesAsync();
        return (ownerId, clusterId);
    }

    private async Task<(Guid OwnerId, Guid ClusterId)> SeedClusterAsync()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();

        var ownerId = Guid.NewGuid();
        var customerId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();

        db.Customers.Add(new Customer
        {
            Id = customerId,
            Name = $"Customer-{customerId:N}",
            LicenseLevel = LicenseLevel.Total,
            LicenseExpiresAt = DateTime.UtcNow.AddYears(1),
            CreatedAt = DateTime.UtcNow
        });

        db.Users.Add(new User
        {
            Id = ownerId,
            Email = $"srv-owner-{ownerId:N}@test.com",
            PasswordHash = "not-a-real-hash",
            Name = $"SrvOwner-{ownerId:N}",
            CustomerId = customerId,
            CreatedAt = DateTime.UtcNow,
            UpdatedAt = DateTime.UtcNow
        });

        db.Clusters.Add(new Cluster
        {
            Id = clusterId,
            OwnerId = ownerId,
            Name = $"Cluster-{clusterId:N}",
            OfflineThresholdSeconds = 60,
            CreatedAt = DateTime.UtcNow
        });

        await db.SaveChangesAsync();
        return (ownerId, clusterId);
    }

    [Fact]
    public async Task ListByCluster_ReturnsServers()
    {
        var (ownerId, clusterId, serverId) = await SeedServerAsync();
        var client = CreateAuthClient(ownerId);

        var response = await client.GetAsync($"/api/servers/cluster/{clusterId}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var servers = await response.Content.ReadFromJsonAsync<List<ServerResponse>>();
        Assert.NotNull(servers);
        Assert.Contains(servers, s => s.Id == serverId);

        var server = servers.First(s => s.Id == serverId);
        Assert.Equal(clusterId, server.ClusterId);
        Assert.Equal("linux", server.Os);
        Assert.Equal("Active", server.IngestMode);
    }

    [Fact]
    public async Task GetById_ReturnsServer()
    {
        var (ownerId, clusterId, serverId) = await SeedServerAsync("test-get-by-id");
        var client = CreateAuthClient(ownerId);

        var response = await client.GetAsync($"/api/servers/{serverId}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var server = await response.Content.ReadFromJsonAsync<ServerResponse>();
        Assert.NotNull(server);
        Assert.Equal(serverId, server.Id);
        Assert.Equal(clusterId, server.ClusterId);
        Assert.Equal("test-get-by-id", server.Name);
        Assert.Equal("linux", server.Os);
    }

    [Fact]
    public async Task GenerateJoinOtp_Returns6DigitOtp()
    {
        var (ownerId, clusterId) = await SeedClusterAsync();
        var client = CreateAuthClient(ownerId);

        var response = await client.PostAsync($"/api/servers/{clusterId}/generate-otp", null);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var otp = await response.Content.ReadFromJsonAsync<GenerateOtpResponse>();
        Assert.NotNull(otp);
        Assert.Equal(6, otp.Otp.Length);
        Assert.True(int.TryParse(otp.Otp, out var otpValue));
        Assert.InRange(otpValue, 100000, 999999);
        Assert.True(otp.ExpiresAt > DateTime.UtcNow);
        Assert.Null(otp.ServerId);
    }

    [Fact]
    public async Task GenerateJoinOtp_RequiresExistingCluster()
    {
        var client = CreateAuthClient();
        var nonExistentClusterId = Guid.NewGuid();

        var response = await client.PostAsync($"/api/servers/{nonExistentClusterId}/generate-otp", null);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task GenerateReconnectOtp_RequiresExistingServer()
    {
        var client = CreateAuthClient();
        var nonExistentServerId = Guid.NewGuid();

        var response = await client.PostAsync($"/api/servers/{nonExistentServerId}/reconnect-otp", null);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task GenerateJoinOtp_ViewerRole_ReturnsForbidden()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();

        var ownerId = Guid.NewGuid();
        var viewerId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();

        var customerId = Guid.NewGuid();

        db.Customers.Add(new Customer
        {
            Id = customerId,
            Name = $"Customer-{customerId:N}",
            LicenseLevel = LicenseLevel.Total,
            LicenseExpiresAt = DateTime.UtcNow.AddYears(1),
            CreatedAt = DateTime.UtcNow
        });

        db.Users.Add(new User
        {
            Id = ownerId,
            Email = $"otp-owner-{ownerId:N}@test.com",
            PasswordHash = "not-a-real-hash",
            Name = $"OtpOwner-{ownerId:N}",
            CustomerId = customerId,
            CreatedAt = DateTime.UtcNow,
            UpdatedAt = DateTime.UtcNow
        });

        db.Users.Add(new User
        {
            Id = viewerId,
            Email = $"viewer-{viewerId:N}@test.com",
            PasswordHash = "not-a-real-hash",
            Name = $"OtpViewer-{viewerId:N}",
            CustomerId = customerId,
            CreatedAt = DateTime.UtcNow,
            UpdatedAt = DateTime.UtcNow
        });

        db.Clusters.Add(new Cluster
        {
            Id = clusterId,
            OwnerId = ownerId,
            Name = $"ViewerOtpCluster-{clusterId:N}",
            OfflineThresholdSeconds = 60,
            CreatedAt = DateTime.UtcNow
        });

        db.ClusterAccessGrants.Add(new ClusterAccessGrant
        {
            Id = Guid.NewGuid(),
            ClusterId = clusterId,
            UserId = viewerId,
            Role = ClusterRole.Viewer,
            CreatedAt = DateTime.UtcNow
        });

        await db.SaveChangesAsync();

        var viewerClient = _factory.CreateAuthenticatedClient(viewerId, $"viewer-{viewerId:N}@test.com");

        var response = await viewerClient.PostAsync($"/api/servers/{clusterId}/generate-otp", null);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Update_ChangesServerName()
    {
        var (ownerId, clusterId) = await SeedClusterWithGrantAsync();

        // Seed a server
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();
        var serverId = Guid.NewGuid();
        db.Servers.Add(new Server
        {
            Id = serverId, ClusterId = clusterId, Name = "old-name",
            Hostname = "host", Os = "linux", IngestMode = IngestMode.Active,
            CreatedAt = DateTime.UtcNow
        });
        await db.SaveChangesAsync();

        var client = CreateAuthClient(ownerId);
        var response = await client.PutAsJsonAsync($"/api/servers/{serverId}", new UpdateServerRequest("new-name", null));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var server = await response.Content.ReadFromJsonAsync<ServerResponse>();
        Assert.NotNull(server);
        Assert.Equal("new-name", server.Name);
    }

    [Fact]
    public async Task TogglePause_SetsFlag()
    {
        var (ownerId, clusterId) = await SeedClusterWithGrantAsync();

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();
        var serverId = Guid.NewGuid();
        db.Servers.Add(new Server
        {
            Id = serverId, ClusterId = clusterId, Name = "srv",
            Hostname = "host", Os = "linux", IngestMode = IngestMode.Active,
            CreatedAt = DateTime.UtcNow
        });
        await db.SaveChangesAsync();

        var client = CreateAuthClient(ownerId);
        var response = await client.PutAsJsonAsync($"/api/servers/{serverId}/pause", new PauseServerRequest(true));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var server = await response.Content.ReadFromJsonAsync<ServerResponse>();
        Assert.NotNull(server);
        Assert.True(server.PlatformPaused);
    }

    [Fact]
    public async Task Delete_RemovesServer()
    {
        var (ownerId, clusterId) = await SeedClusterWithGrantAsync();

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();
        var serverId = Guid.NewGuid();
        db.Servers.Add(new Server
        {
            Id = serverId, ClusterId = clusterId, Name = "to-delete",
            Hostname = "host", Os = "linux", IngestMode = IngestMode.Active,
            CreatedAt = DateTime.UtcNow
        });
        await db.SaveChangesAsync();

        var client = CreateAuthClient(ownerId);
        var response = await client.DeleteAsync($"/api/servers/{serverId}");
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);

        var getResponse = await client.GetAsync($"/api/servers/{serverId}");
        Assert.Equal(HttpStatusCode.NotFound, getResponse.StatusCode);
    }
}
