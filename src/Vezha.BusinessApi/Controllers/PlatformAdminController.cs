using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Vezha.BusinessApi.Dtos;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;

namespace Vezha.BusinessApi.Controllers;

[ApiController]
[Route("api/platform-admin")]
[Authorize]
public class PlatformAdminController : ControllerBase
{
    private readonly IBusinessDbContext _db;

    public PlatformAdminController(IBusinessDbContext db)
    {
        _db = db;
    }

    private bool IsPlatformAdmin() => User.FindFirstValue("is_platform_admin") == "true";

    [HttpGet("users")]
    public async Task<ActionResult<List<UserLicenseResponse>>> GetUsers(CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();
        var users = await _db.Users
            .Where(u => !u.IsPlatformAdmin)
            .Select(u => new UserLicenseResponse(
                u.Id, u.Email, u.Name, u.LicenseLevel.ToString(),
                u.LicenseExpiresAt, u.PlatformPaused,
                u.IpMismatchPolicy.ToString(), u.CreatedAt))
            .ToListAsync(ct);

        return Ok(users);
    }

    [HttpPut("users/{userId:guid}/license")]
    public async Task<ActionResult<UserLicenseResponse>> UpdateLicense(Guid userId, [FromBody] UpdateLicenseRequest request, CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var user = await _db.Users.FindAsync(new object[] { userId }, ct);
        if (user is null) return NotFound();

        if (!Enum.TryParse<LicenseLevel>(request.LicenseLevel, true, out var level))
            return BadRequest(new { error = "Invalid license level" });

        user.LicenseLevel = level;
        if (request.LicenseExpiresAt.HasValue)
            user.LicenseExpiresAt = request.LicenseExpiresAt;

        await _db.SaveChangesAsync(ct);

        return Ok(new UserLicenseResponse(user.Id, user.Email, user.Name, user.LicenseLevel.ToString(),
            user.LicenseExpiresAt, user.PlatformPaused,
            user.IpMismatchPolicy.ToString(), user.CreatedAt));
    }

    [HttpPut("users/{userId:guid}/pause")]
    public async Task<ActionResult<UserLicenseResponse>> SetPlatformPause(Guid userId, [FromBody] SetPlatformPauseRequest request, CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var user = await _db.Users.FindAsync(new object[] { userId }, ct);
        if (user is null) return NotFound();

        user.PlatformPaused = request.Paused;
        await _db.SaveChangesAsync(ct);

        return Ok(new UserLicenseResponse(user.Id, user.Email, user.Name, user.LicenseLevel.ToString(),
            user.LicenseExpiresAt, user.PlatformPaused,
            user.IpMismatchPolicy.ToString(), user.CreatedAt));
    }

    [HttpPut("users/{userId:guid}/ip-policy")]
    public async Task<ActionResult<UserLicenseResponse>> UpdateIpPolicy(Guid userId, [FromBody] UpdateIpPolicyRequest request, CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var user = await _db.Users.FindAsync(new object[] { userId }, ct);
        if (user is null) return NotFound();

        if (!Enum.TryParse<IpMismatchPolicy>(request.IpMismatchPolicy, true, out var policy))
            return BadRequest(new { error = "Invalid IP mismatch policy" });

        user.IpMismatchPolicy = policy;
        await _db.SaveChangesAsync(ct);

        return Ok(new UserLicenseResponse(user.Id, user.Email, user.Name, user.LicenseLevel.ToString(),
            user.LicenseExpiresAt, user.PlatformPaused,
            user.IpMismatchPolicy.ToString(), user.CreatedAt));
    }

    [HttpGet("geo-blocks/{userId:guid}")]
    public async Task<ActionResult<List<GeoBlockResponse>>> GetGeoBlocks(Guid userId, CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var blocks = await _db.GeoBlocks
            .Where(g => g.UserId == userId)
            .Select(g => new GeoBlockResponse(g.Id, g.UserId, g.Level.ToString(), g.Code, g.CreatedAt))
            .ToListAsync(ct);

        return Ok(blocks);
    }

    [HttpPost("geo-blocks")]
    public async Task<ActionResult<GeoBlockResponse>> CreateGeoBlock([FromBody] CreateGeoBlockRequest request, CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var user = await _db.Users.FindAsync(new object[] { request.UserId }, ct);
        if (user is null) return BadRequest(new { error = "User not found" });

        if (!Enum.TryParse<GeoBlockLevel>(request.Level, true, out var level))
            return BadRequest(new { error = "Invalid geo block level" });

        var block = new GeoBlock
        {
            Id = Guid.NewGuid(),
            UserId = request.UserId,
            Level = level,
            Code = request.Code,
            CreatedAt = DateTime.UtcNow
        };

        _db.GeoBlocks.Add(block);
        await _db.SaveChangesAsync(ct);

        return CreatedAtAction(nameof(GetGeoBlocks), new { userId = block.UserId },
            new GeoBlockResponse(block.Id, block.UserId, block.Level.ToString(), block.Code, block.CreatedAt));
    }

    [HttpDelete("geo-blocks/{id:guid}")]
    public async Task<IActionResult> DeleteGeoBlock(Guid id, CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var block = await _db.GeoBlocks.FindAsync(new object[] { id }, ct);
        if (block is null) return NotFound();

        _db.GeoBlocks.Remove(block);
        await _db.SaveChangesAsync(ct);

        return NoContent();
    }
}
