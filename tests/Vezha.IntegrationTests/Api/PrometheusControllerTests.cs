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

public class PrometheusControllerTests : IClassFixture<VezhaWebApplicationFactory>
{
    private readonly VezhaWebApplicationFactory _factory;

    public PrometheusControllerTests(VezhaWebApplicationFactory factory)
    {
        _factory = factory;
    }

    /// <summary>
    /// Registers a real user via the auth API and returns an authenticated client + userId.
    /// </summary>
    private async Task<(HttpClient Client, Guid UserId)> CreateRegisteredAuthClientAsync(bool isPlatformAdmin = false)
    {
        var anonClient = _factory.CreateClient();
        var email = $"prom-test-{Guid.NewGuid():N}@test.com";
        var registerRequest = new RegisterRequest(
            Email: email,
            Password: "TestPassword123!",
            Name: $"PromUser-{Guid.NewGuid():N}"
        );
        var registerResponse = await anonClient.PostAsJsonAsync("/api/auth/register", registerRequest);
        Assert.Equal(HttpStatusCode.OK, registerResponse.StatusCode);

        var tokenResponse = await registerResponse.Content.ReadFromJsonAsync<TokenResponse>();
        Assert.NotNull(tokenResponse);

        var handler = new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler();
        var jwtToken = handler.ReadJwtToken(tokenResponse.AccessToken);
        var userIdClaim = jwtToken.Claims.First(c =>
            c.Type == System.Security.Claims.ClaimTypes.NameIdentifier
            || c.Type == "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier");
        var userId = Guid.Parse(userIdClaim.Value);

        var client = _factory.CreateAuthenticatedClient(userId, email, isPlatformAdmin);
        return (client, userId);
    }

    private async Task SeedServersForUserAsync(Guid userId, int serverCount)
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();

        var cluster = new Cluster
        {
            Id = Guid.NewGuid(),
            OwnerId = userId,
            Name = $"PromCluster-{Guid.NewGuid():N}",
            OfflineThresholdSeconds = 60,
            CreatedAt = DateTime.UtcNow
        };
        db.Clusters.Add(cluster);

        for (var i = 0; i < serverCount; i++)
        {
            db.Servers.Add(new Server
            {
                Id = Guid.NewGuid(),
                ClusterId = cluster.Id,
                Name = $"server-{i}",
                Hostname = $"host-{i}.example.com",
                Os = "Linux",
                IngestMode = IngestMode.Active,
                CreatedAt = DateTime.UtcNow
            });
        }

        await db.SaveChangesAsync();
    }

    [Fact]
    public async Task ReturnsPrometheusFormat()
    {
        var (client, userId) = await CreateRegisteredAuthClientAsync();

        await SeedServersForUserAsync(userId, 2);

        var response = await client.GetAsync($"/api/prometheus/user/{userId}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var contentType = response.Content.Headers.ContentType?.MediaType;
        Assert.Equal("text/plain", contentType);

        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("vezha_server_info", body);
        Assert.Contains("vezha_user_servers_total", body);
        Assert.Contains(userId.ToString(), body);
        Assert.Contains("server-0", body);
        Assert.Contains("server-1", body);
        Assert.Contains("# HELP vezha_server_info", body);
        Assert.Contains("# TYPE vezha_server_info gauge", body);
    }

    [Fact]
    public async Task NotFound_ForUnknownUser()
    {
        var (client, _) = await CreateRegisteredAuthClientAsync(isPlatformAdmin: true);
        var unknownId = Guid.NewGuid();

        var response = await client.GetAsync($"/api/prometheus/user/{unknownId}");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task NoServers_ReturnsComment()
    {
        var (client, userId) = await CreateRegisteredAuthClientAsync();

        // Do not seed any servers
        var response = await client.GetAsync($"/api/prometheus/user/{userId}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("# No servers found for this user", body);
    }
}
