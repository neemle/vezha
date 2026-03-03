using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.IdentityModel.Tokens;

namespace Vezha.BusinessApi.Services;

public class JwtService
{
    private readonly string _secret;
    private readonly string _issuer;
    private readonly int _expiryMinutes;
    private readonly int _refreshExpiryDays;

    public JwtService(IConfiguration configuration)
    {
        _secret = configuration.GetValue("JWT_SECRET", "VezhaDevSecret_ChangeInProduction_AtLeast32Chars!")!;
        _issuer = configuration.GetValue("JWT_ISSUER", "vezha")!;
        _expiryMinutes = configuration.GetValue("JWT_EXPIRY_MINUTES", 60);
        _refreshExpiryDays = configuration.GetValue("JWT_REFRESH_EXPIRY_DAYS", 7);
    }

    public (string AccessToken, string RefreshToken, DateTime ExpiresAt) GenerateTokens(Guid userId, string email, bool isPlatformAdmin)
    {
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_secret));
        var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

        var expiresAt = DateTime.UtcNow.AddMinutes(_expiryMinutes);
        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, userId.ToString()),
            new(ClaimTypes.NameIdentifier, userId.ToString()),
            new(JwtRegisteredClaimNames.Email, email),
            new(ClaimTypes.Email, email),
            new("is_platform_admin", isPlatformAdmin ? "true" : "false")
        };

        var token = new JwtSecurityToken(
            issuer: _issuer,
            audience: _issuer,
            claims: claims,
            expires: expiresAt,
            signingCredentials: credentials);

        var accessToken = new JwtSecurityTokenHandler().WriteToken(token);

        var refreshExpiresAt = DateTime.UtcNow.AddDays(_refreshExpiryDays);
        var refreshClaims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, userId.ToString()),
            new("token_type", "refresh")
        };

        var refreshTokenObj = new JwtSecurityToken(
            issuer: _issuer,
            audience: _issuer,
            claims: refreshClaims,
            expires: refreshExpiresAt,
            signingCredentials: credentials);

        var refreshToken = new JwtSecurityTokenHandler().WriteToken(refreshTokenObj);

        return (accessToken, refreshToken, expiresAt);
    }

    public ClaimsPrincipal? ValidateToken(string token)
    {
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_secret));
        var handler = new JwtSecurityTokenHandler { MapInboundClaims = true };

        try
        {
            return handler.ValidateToken(token, new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidateAudience = true,
                ValidateLifetime = true,
                ValidateIssuerSigningKey = true,
                ValidIssuer = _issuer,
                ValidAudience = _issuer,
                IssuerSigningKey = key
            }, out _);
        }
        catch
        {
            return null;
        }
    }
}
