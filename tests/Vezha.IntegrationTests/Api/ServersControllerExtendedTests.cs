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

public class ServersControllerExtendedTests : IClassFixture<VezhaWebApplicationFactory>
{
    private readonly VezhaWebApplicationFactory _factory;

    public ServersControllerExtendedTests(VezhaWebApplicationFactory factory)
    {
        _factory = factory;
    }

    private HttpClient CreateAuthClient(Guid? userId = null)
    {
        var id = userId ?? Guid.NewGuid();
        return _factory.CreateAuthenticatedClient(id, $"srv-ext-{id:N}@test.com");
    }

    private async Task<(Guid OwnerId, Guid ClusterId, Guid ServerId)> SeedServerAsync(
        string? serverName = null,
        string? hostname = null,
        string os = "linux",
        IngestMode ingestMode = IngestMode.Active,
        string? pinnedIp = null,
        bool platformPaused = false)
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();

        var ownerId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        var serverId = Guid.NewGuid();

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
            Email = $"srv-ext-owner-{ownerId:N}@test.com",
            PasswordHash = "not-a-real-hash",
            Name = $"SrvExtOwner-{ownerId:N}",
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
            Hostname = hostname ?? $"host-{serverId:N}",
            Os = os,
            IngestMode = ingestMode,
            PinnedIp = pinnedIp,
            PlatformPaused = platformPaused,
            CreatedAt = DateTime.UtcNow
        });

        await db.SaveChangesAsync();
        return (ownerId, clusterId, serverId);
    }

    [Fact]
    public async Task GetById_ExistingServer_Returns200()
    {
        var serverName = $"ext-test-server-{Guid.NewGuid():N}";
        var hostname = $"ext-host-{Guid.NewGuid():N}.example.com";
        var (ownerId, clusterId, serverId) = await SeedServerAsync(
            serverName: serverName,
            hostname: hostname,
            os: "windows",
            ingestMode: IngestMode.Active,
            pinnedIp: "10.0.0.42",
            platformPaused: false);

        var client = CreateAuthClient(ownerId);

        var response = await client.GetAsync($"/api/servers/{serverId}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var server = await response.Content.ReadFromJsonAsync<ServerResponse>();
        Assert.NotNull(server);
        Assert.Equal(serverId, server.Id);
        Assert.Equal(clusterId, server.ClusterId);
        Assert.Equal(serverName, server.Name);
        Assert.Equal(hostname, server.Hostname);
        Assert.Equal("windows", server.Os);
        Assert.Equal("10.0.0.42", server.PinnedIp);
        Assert.False(server.PlatformPaused);
        Assert.Equal("Active", server.IngestMode);
        Assert.True(server.CreatedAt <= DateTime.UtcNow);
        Assert.True(server.CreatedAt > DateTime.UtcNow.AddMinutes(-5));
    }

    [Fact]
    public async Task ReconnectOtp_ExistingServer_Returns200()
    {
        var (ownerId, _, serverId) = await SeedServerAsync(serverName: "reconnect-otp-target");
        var client = CreateAuthClient(ownerId);

        var response = await client.PostAsync($"/api/servers/{serverId}/reconnect-otp", null);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var otp = await response.Content.ReadFromJsonAsync<GenerateOtpResponse>();
        Assert.NotNull(otp);

        // OTP should be a 6-digit numeric string
        Assert.Equal(6, otp.Otp.Length);
        Assert.True(int.TryParse(otp.Otp, out var otpValue));
        Assert.InRange(otpValue, 100000, 999999);

        // ExpiresAt should be in the future
        Assert.True(otp.ExpiresAt > DateTime.UtcNow);

        // ServerId should be set for reconnect OTPs
        Assert.NotNull(otp.ServerId);
        Assert.Equal(serverId, otp.ServerId);
    }
}
