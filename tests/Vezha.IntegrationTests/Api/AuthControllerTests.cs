using System.Net;
using System.Net.Http.Json;
using Vezha.BusinessApi.Dtos;
using Vezha.IntegrationTests.Fixtures;
using Xunit;

namespace Vezha.IntegrationTests.Api;

public class AuthControllerTests : IClassFixture<VezhaWebApplicationFactory>
{
    private readonly VezhaWebApplicationFactory _factory;

    public AuthControllerTests(VezhaWebApplicationFactory factory)
    {
        _factory = factory;
    }

    private static RegisterRequest MakeRegisterRequest(string? email = null)
    {
        return new RegisterRequest(
            Email: email ?? $"user-{Guid.NewGuid():N}@test.com",
            Password: "SecurePassword123!",
            Name: "Test User"
        );
    }

    [Fact]
    public async Task Register_WithValidData_ReturnsTokens()
    {
        var client = _factory.CreateClient();
        var request = MakeRegisterRequest();

        var response = await client.PostAsJsonAsync("/api/auth/register", request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var token = await response.Content.ReadFromJsonAsync<TokenResponse>();
        Assert.NotNull(token);
        Assert.False(string.IsNullOrWhiteSpace(token.AccessToken));
        Assert.False(string.IsNullOrWhiteSpace(token.RefreshToken));
        Assert.True(token.ExpiresAt > DateTime.UtcNow);
    }

    [Fact]
    public async Task Register_WithDuplicateEmail_ReturnsConflict()
    {
        var client = _factory.CreateClient();
        var email = $"dup-{Guid.NewGuid():N}@test.com";
        var request = MakeRegisterRequest(email);

        var firstResponse = await client.PostAsJsonAsync("/api/auth/register", request);
        Assert.Equal(HttpStatusCode.OK, firstResponse.StatusCode);

        var secondResponse = await client.PostAsJsonAsync("/api/auth/register", request);
        Assert.Equal(HttpStatusCode.Conflict, secondResponse.StatusCode);
    }

    [Fact]
    public async Task Login_WithValidCredentials_ReturnsTokens()
    {
        var client = _factory.CreateClient();
        var email = $"login-{Guid.NewGuid():N}@test.com";
        var password = "SecurePassword123!";
        var registerRequest = new RegisterRequest(email, password, "Login User");

        var registerResponse = await client.PostAsJsonAsync("/api/auth/register", registerRequest);
        Assert.Equal(HttpStatusCode.OK, registerResponse.StatusCode);

        var loginRequest = new LoginRequest(email, password);
        var loginResponse = await client.PostAsJsonAsync("/api/auth/login", loginRequest);

        Assert.Equal(HttpStatusCode.OK, loginResponse.StatusCode);

        var token = await loginResponse.Content.ReadFromJsonAsync<TokenResponse>();
        Assert.NotNull(token);
        Assert.False(string.IsNullOrWhiteSpace(token.AccessToken));
        Assert.False(string.IsNullOrWhiteSpace(token.RefreshToken));
        Assert.True(token.ExpiresAt > DateTime.UtcNow);
    }

    [Fact]
    public async Task Login_WithInvalidPassword_ReturnsUnauthorized()
    {
        var client = _factory.CreateClient();
        var email = $"badpw-{Guid.NewGuid():N}@test.com";
        var registerRequest = new RegisterRequest(email, "CorrectPassword123!", "User");

        await client.PostAsJsonAsync("/api/auth/register", registerRequest);

        var loginRequest = new LoginRequest(email, "WrongPassword123!");
        var loginResponse = await client.PostAsJsonAsync("/api/auth/login", loginRequest);

        Assert.Equal(HttpStatusCode.Unauthorized, loginResponse.StatusCode);
    }

    [Fact]
    public async Task Login_WithNonexistentEmail_ReturnsUnauthorized()
    {
        var client = _factory.CreateClient();
        var loginRequest = new LoginRequest($"nonexistent-{Guid.NewGuid():N}@test.com", "AnyPassword123!");

        var loginResponse = await client.PostAsJsonAsync("/api/auth/login", loginRequest);

        Assert.Equal(HttpStatusCode.Unauthorized, loginResponse.StatusCode);
    }

    [Fact]
    public async Task Refresh_WithValidRefreshToken_ReturnsNewTokens()
    {
        var client = _factory.CreateClient();
        var email = $"refresh-{Guid.NewGuid():N}@test.com";
        var registerRequest = new RegisterRequest(email, "SecurePassword123!", "Refresh User");

        var registerResponse = await client.PostAsJsonAsync("/api/auth/register", registerRequest);
        Assert.Equal(HttpStatusCode.OK, registerResponse.StatusCode);

        var registerToken = await registerResponse.Content.ReadFromJsonAsync<TokenResponse>();
        Assert.NotNull(registerToken);

        var refreshRequest = new RefreshTokenRequest(registerToken.RefreshToken);
        var refreshResponse = await client.PostAsJsonAsync("/api/auth/refresh", refreshRequest);

        Assert.Equal(HttpStatusCode.OK, refreshResponse.StatusCode);

        var newToken = await refreshResponse.Content.ReadFromJsonAsync<TokenResponse>();
        Assert.NotNull(newToken);
        Assert.False(string.IsNullOrWhiteSpace(newToken.AccessToken));
        Assert.False(string.IsNullOrWhiteSpace(newToken.RefreshToken));
        Assert.True(newToken.ExpiresAt > DateTime.UtcNow);
    }

    [Fact]
    public async Task Refresh_WithInvalidToken_ReturnsUnauthorized()
    {
        var client = _factory.CreateClient();
        var refreshRequest = new RefreshTokenRequest("completely.invalid.token");

        var refreshResponse = await client.PostAsJsonAsync("/api/auth/refresh", refreshRequest);

        Assert.Equal(HttpStatusCode.Unauthorized, refreshResponse.StatusCode);
    }
}
