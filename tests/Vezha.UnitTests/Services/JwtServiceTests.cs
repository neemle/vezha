using Microsoft.Extensions.Configuration;
using Vezha.BusinessApi.Services;
using Xunit;

namespace Vezha.UnitTests.Services;

public class JwtServiceTests
{
    private readonly JwtService _jwtService;

    public JwtServiceTests()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["JWT_SECRET"] = "TestSecretKeyThatIsAtLeast32CharactersLong!",
                ["JWT_ISSUER"] = "test-vezha",
                ["JWT_EXPIRY_MINUTES"] = "30",
                ["JWT_REFRESH_EXPIRY_DAYS"] = "7"
            })
            .Build();

        _jwtService = new JwtService(config);
    }

    [Fact]
    public void GenerateTokens_ReturnsValidTokens()
    {
        var userId = Guid.NewGuid();
        var (accessToken, refreshToken, expiresAt) = _jwtService.GenerateTokens(userId, "test@example.com", false);

        Assert.NotEmpty(accessToken);
        Assert.NotEmpty(refreshToken);
        Assert.True(expiresAt > DateTime.UtcNow);
    }

    [Fact]
    public void ValidateToken_WithValidAccessToken_ReturnsClaimsPrincipal()
    {
        var userId = Guid.NewGuid();
        var (accessToken, _, _) = _jwtService.GenerateTokens(userId, "test@example.com", false);

        var principal = _jwtService.ValidateToken(accessToken);

        Assert.NotNull(principal);
    }

    [Fact]
    public void ValidateToken_WithInvalidToken_ReturnsNull()
    {
        var principal = _jwtService.ValidateToken("invalid.token.here");
        Assert.Null(principal);
    }

    [Fact]
    public void GenerateTokens_ForPlatformAdmin_IncludesAdminClaim()
    {
        var userId = Guid.NewGuid();
        var (accessToken, _, _) = _jwtService.GenerateTokens(userId, "admin@example.com", true);

        var principal = _jwtService.ValidateToken(accessToken);
        Assert.NotNull(principal);

        var adminClaim = principal!.FindFirst("is_platform_admin");
        Assert.NotNull(adminClaim);
        Assert.Equal("true", adminClaim!.Value);
    }

    [Fact]
    public void ValidateToken_WithRefreshToken_ReturnsClaimsPrincipal()
    {
        var userId = Guid.NewGuid();
        var (_, refreshToken, _) = _jwtService.GenerateTokens(userId, "test@example.com", false);

        var principal = _jwtService.ValidateToken(refreshToken);
        Assert.NotNull(principal);

        var tokenType = principal!.FindFirst("token_type");
        Assert.NotNull(tokenType);
        Assert.Equal("refresh", tokenType!.Value);
    }
}
