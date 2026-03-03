using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Vezha.BusinessApi.Dtos;
using Vezha.BusinessApi.Services;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;

namespace Vezha.BusinessApi.Controllers;

[ApiController]
[Route("api/[controller]")]
public class AuthController : ControllerBase
{
    private readonly IBusinessDbContext _db;
    private readonly JwtService _jwt;

    public AuthController(IBusinessDbContext db, JwtService jwt)
    {
        _db = db;
        _jwt = jwt;
    }

    [HttpPost("register")]
    public async Task<ActionResult<TokenResponse>> Register([FromBody] RegisterRequest request, CancellationToken ct)
    {
        var exists = await _db.Users.AnyAsync(u => u.Email == request.Email, ct);
        if (exists) return Conflict(new { error = "Email already registered" });

        var customer = new Customer
        {
            Id = Guid.NewGuid(),
            Name = request.Name,
            LicenseLevel = LicenseLevel.Level360,
            CreatedAt = DateTime.UtcNow
        };
        _db.Customers.Add(customer);

        var user = new User
        {
            Id = Guid.NewGuid(),
            Email = request.Email,
            PasswordHash = PasswordService.Hash(request.Password),
            Name = request.Name,
            CustomerId = customer.Id,
            CreatedAt = DateTime.UtcNow,
            UpdatedAt = DateTime.UtcNow
        };

        _db.Users.Add(user);
        await _db.SaveChangesAsync(ct);

        // Process pending cluster invitations for this email
        var invitations = await _db.ClusterInvitations
            .Where(i => i.Email == request.Email)
            .ToListAsync(ct);

        foreach (var invitation in invitations)
        {
            _db.ClusterAccessGrants.Add(new ClusterAccessGrant
            {
                Id = Guid.NewGuid(),
                ClusterId = invitation.ClusterId,
                UserId = user.Id,
                Role = invitation.Role,
                CreatedAt = DateTime.UtcNow
            });
        }

        if (invitations.Count > 0)
        {
            _db.ClusterInvitations.RemoveRange(invitations);
            await _db.SaveChangesAsync(ct);
        }

        var (access, refresh, expires) = _jwt.GenerateTokens(user.Id, user.Email, user.IsPlatformAdmin);
        return Ok(new TokenResponse(access, refresh, expires));
    }

    [HttpPost("login")]
    public async Task<ActionResult<TokenResponse>> Login([FromBody] LoginRequest request, CancellationToken ct)
    {
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Email == request.Email, ct);
        if (user is null || !PasswordService.Verify(request.Password, user.PasswordHash))
            return Unauthorized(new { error = "Invalid credentials" });

        var (access, refresh, expires) = _jwt.GenerateTokens(user.Id, user.Email, user.IsPlatformAdmin);
        return Ok(new TokenResponse(access, refresh, expires));
    }

    [HttpPost("refresh")]
    public async Task<ActionResult<TokenResponse>> Refresh([FromBody] RefreshTokenRequest request, CancellationToken ct)
    {
        var principal = _jwt.ValidateToken(request.RefreshToken);
        if (principal is null) return Unauthorized(new { error = "Invalid refresh token" });

        var tokenType = principal.FindFirst("token_type")?.Value;
        if (tokenType != "refresh") return Unauthorized(new { error = "Invalid token type" });

        var userIdStr = principal.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value;
        if (!Guid.TryParse(userIdStr, out var userId)) return Unauthorized(new { error = "Invalid token" });

        var user = await _db.Users.FindAsync(new object[] { userId }, ct);
        if (user is null) return Unauthorized(new { error = "User not found" });

        var (access, refresh, expires) = _jwt.GenerateTokens(user.Id, user.Email, user.IsPlatformAdmin);
        return Ok(new TokenResponse(access, refresh, expires));
    }
}
