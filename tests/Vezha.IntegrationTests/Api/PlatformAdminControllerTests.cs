using System.Net;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Vezha.BusinessApi.Dtos;
using Vezha.Infrastructure.Data;
using Vezha.IntegrationTests.Fixtures;
using Xunit;

namespace Vezha.IntegrationTests.Api;

public class PlatformAdminControllerTests : IClassFixture<VezhaWebApplicationFactory>
{
    private readonly VezhaWebApplicationFactory _factory;

    public PlatformAdminControllerTests(VezhaWebApplicationFactory factory)
    {
        _factory = factory;
    }

    /// <summary>
    /// Registers a real user via the auth API and returns an
    /// authenticated client, the userId, and the customerId.
    /// </summary>
    private async Task<(HttpClient Client, Guid UserId, Guid CustomerId)>
        CreateRegisteredAuthClientAsync(bool isPlatformAdmin = true)
    {
        var anonClient = _factory.CreateClient();
        var email = $"padmin-test-{Guid.NewGuid():N}@test.com";
        var registerRequest = new RegisterRequest(
            Email: email,
            Password: "TestPassword123!",
            Name: $"PAdminUser-{Guid.NewGuid():N}"
        );
        var registerResponse = await anonClient.PostAsJsonAsync(
            "/api/auth/register", registerRequest);
        Assert.Equal(HttpStatusCode.OK, registerResponse.StatusCode);

        var tokenResponse = await registerResponse.Content
            .ReadFromJsonAsync<TokenResponse>();
        Assert.NotNull(tokenResponse);

        var handler =
            new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler();
        var jwtToken = handler.ReadJwtToken(tokenResponse.AccessToken);
        var userIdClaim = jwtToken.Claims.First(c =>
            c.Type == System.Security.Claims.ClaimTypes.NameIdentifier
            || c.Type == "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier");
        var userId = Guid.Parse(userIdClaim.Value);

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider
            .GetRequiredService<BusinessDbContext>();
        var user = await db.Users.FirstAsync(u => u.Id == userId);
        var customerId = user.CustomerId;

        var client = _factory.CreateAuthenticatedClient(userId, email, isPlatformAdmin);
        return (client, userId, customerId);
    }

    [Fact]
    public async Task UpdateLicense_ChangesLicenseLevel()
    {
        var (client, _, customerId) =
            await CreateRegisteredAuthClientAsync();

        var request = new UpdateLicenseRequest(
            "Total", DateTime.UtcNow.AddYears(2));
        var response = await client.PutAsJsonAsync(
            $"/api/platform-admin/customers/{customerId}/license",
            request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var updated = await response.Content
            .ReadFromJsonAsync<CustomerResponse>();
        Assert.NotNull(updated);
        Assert.Equal("Total", updated.LicenseLevel);
        Assert.Equal(customerId, updated.Id);
    }

    [Fact]
    public async Task PauseCustomer_SetsPausedFlag()
    {
        var (client, _, customerId) =
            await CreateRegisteredAuthClientAsync();

        var request = new SetPlatformPauseRequest(true);
        var response = await client.PutAsJsonAsync(
            $"/api/platform-admin/customers/{customerId}/pause",
            request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var updated = await response.Content
            .ReadFromJsonAsync<CustomerResponse>();
        Assert.NotNull(updated);
        Assert.True(updated.PlatformPaused);
        Assert.Equal(customerId, updated.Id);
    }

    [Fact]
    public async Task CreateGeoBlock_ReturnsCreated()
    {
        var (client, _, customerId) =
            await CreateRegisteredAuthClientAsync();

        var request = new CreateGeoBlockRequest(
            customerId, "Country", "UA");
        var response = await client.PostAsJsonAsync(
            "/api/platform-admin/geo-blocks", request);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);

        var block = await response.Content
            .ReadFromJsonAsync<GeoBlockResponse>();
        Assert.NotNull(block);
        Assert.Equal(customerId, block.CustomerId);
        Assert.Equal("Country", block.Level);
        Assert.Equal("UA", block.Code);
        Assert.NotEqual(Guid.Empty, block.Id);
    }

    [Fact]
    public async Task GetGeoBlocks_ReturnsBlocks()
    {
        var (client, _, customerId) =
            await CreateRegisteredAuthClientAsync();

        await client.PostAsJsonAsync(
            "/api/platform-admin/geo-blocks",
            new CreateGeoBlockRequest(customerId, "Country", "US"));
        await client.PostAsJsonAsync(
            "/api/platform-admin/geo-blocks",
            new CreateGeoBlockRequest(customerId, "Continent", "EU"));

        var response = await client.GetAsync(
            $"/api/platform-admin/geo-blocks/{customerId}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var blocks = await response.Content
            .ReadFromJsonAsync<List<GeoBlockResponse>>();
        Assert.NotNull(blocks);
        Assert.Equal(2, blocks.Count);
        Assert.Contains(blocks,
            b => b.Code == "US" && b.Level == "Country");
        Assert.Contains(blocks,
            b => b.Code == "EU" && b.Level == "Continent");
    }

    [Fact]
    public async Task GetCustomers_NonAdmin_ReturnsForbidden()
    {
        var userId = Guid.NewGuid();
        var client = _factory.CreateAuthenticatedClient(
            userId, $"nonadmin-{userId:N}@test.com",
            isPlatformAdmin: false);

        var response = await client.GetAsync(
            "/api/platform-admin/customers");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task GetCustomers_PlatformAdmin_ReturnsOk()
    {
        var userId = Guid.NewGuid();
        var client = _factory.CreateAuthenticatedClient(
            userId, $"admin-{userId:N}@test.com",
            isPlatformAdmin: true);

        var response = await client.GetAsync(
            "/api/platform-admin/customers");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task DeleteGeoBlock_RemovesBlock()
    {
        var (client, _, customerId) =
            await CreateRegisteredAuthClientAsync();

        var createResponse = await client.PostAsJsonAsync(
            "/api/platform-admin/geo-blocks",
            new CreateGeoBlockRequest(customerId, "Country", "DE"));
        Assert.Equal(HttpStatusCode.Created, createResponse.StatusCode);

        var created = await createResponse.Content
            .ReadFromJsonAsync<GeoBlockResponse>();
        Assert.NotNull(created);

        var deleteResponse = await client.DeleteAsync(
            $"/api/platform-admin/geo-blocks/{created.Id}");
        Assert.Equal(HttpStatusCode.NoContent, deleteResponse.StatusCode);

        var getResponse = await client.GetAsync(
            $"/api/platform-admin/geo-blocks/{customerId}");
        Assert.Equal(HttpStatusCode.OK, getResponse.StatusCode);

        var blocks = await getResponse.Content
            .ReadFromJsonAsync<List<GeoBlockResponse>>();
        Assert.NotNull(blocks);
        Assert.DoesNotContain(blocks, b => b.Id == created.Id);
    }
}
