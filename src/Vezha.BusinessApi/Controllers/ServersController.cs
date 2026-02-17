using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Vezha.BusinessApi.Dtos;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;

namespace Vezha.BusinessApi.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize]
public class ServersController : ControllerBase
{
    private readonly IBusinessDbContext _db;

    public ServersController(IBusinessDbContext db)
    {
        _db = db;
    }

    private Guid GetUserId() => Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
    private bool IsPlatformAdmin() => User.FindFirstValue("is_platform_admin") == "true";

    private async Task<ClusterRole?> GetClusterRoleAsync(Guid clusterId, CancellationToken ct)
    {
        var userId = GetUserId();
        var grant = await _db.ClusterAccessGrants
            .FirstOrDefaultAsync(g => g.ClusterId == clusterId && g.UserId == userId, ct);
        return grant?.Role;
    }

    [HttpGet("cluster/{clusterId:guid}")]
    public async Task<ActionResult<List<ServerResponse>>> GetByCluster(Guid clusterId, [FromQuery] string? search, CancellationToken ct)
    {
        var role = await GetClusterRoleAsync(clusterId, ct);
        if (role is null && !IsPlatformAdmin()) return Forbid();

        var query = _db.Servers.Where(s => s.ClusterId == clusterId);

        if (!string.IsNullOrWhiteSpace(search))
            query = query.Where(s => s.Name.Contains(search) || s.Hostname.Contains(search));

        var servers = await query
            .Select(s => new ServerResponse(s.Id, s.ClusterId, s.Name, s.Hostname, s.Os,
                s.PinnedIp, s.PlatformPaused, s.IngestMode.ToString(), s.CreatedAt))
            .ToListAsync(ct);

        return Ok(servers);
    }

    [HttpGet("{id:guid}")]
    public async Task<ActionResult<ServerResponse>> GetById(Guid id, CancellationToken ct)
    {
        var s = await _db.Servers.FindAsync(new object[] { id }, ct);
        if (s is null) return NotFound();

        var role = await GetClusterRoleAsync(s.ClusterId, ct);
        if (role is null && !IsPlatformAdmin()) return Forbid();

        return Ok(new ServerResponse(s.Id, s.ClusterId, s.Name, s.Hostname, s.Os,
            s.PinnedIp, s.PlatformPaused, s.IngestMode.ToString(), s.CreatedAt));
    }

    [HttpPut("{id:guid}")]
    public async Task<ActionResult<ServerResponse>> Update(Guid id, [FromBody] UpdateServerRequest request, CancellationToken ct)
    {
        var server = await _db.Servers.FindAsync(new object[] { id }, ct);
        if (server is null) return NotFound();

        var role = await GetClusterRoleAsync(server.ClusterId, ct);
        if (role is null || role > ClusterRole.Admin) return Forbid();

        if (request.Name is not null) server.Name = request.Name;
        if (request.IngestMode is not null)
        {
            if (!Enum.TryParse<IngestMode>(request.IngestMode, true, out var mode))
                return BadRequest(new { error = "Invalid ingest mode" });
            server.IngestMode = mode;
        }

        await _db.SaveChangesAsync(ct);

        return Ok(new ServerResponse(server.Id, server.ClusterId, server.Name, server.Hostname, server.Os,
            server.PinnedIp, server.PlatformPaused, server.IngestMode.ToString(), server.CreatedAt));
    }

    [HttpPut("{id:guid}/pause")]
    public async Task<ActionResult<ServerResponse>> TogglePause(Guid id, [FromBody] PauseServerRequest request, CancellationToken ct)
    {
        var server = await _db.Servers.FindAsync(new object[] { id }, ct);
        if (server is null) return NotFound();

        var role = await GetClusterRoleAsync(server.ClusterId, ct);
        if (role is null || role > ClusterRole.Admin) return Forbid();

        server.PlatformPaused = request.PlatformPaused;
        await _db.SaveChangesAsync(ct);

        return Ok(new ServerResponse(server.Id, server.ClusterId, server.Name, server.Hostname, server.Os,
            server.PinnedIp, server.PlatformPaused, server.IngestMode.ToString(), server.CreatedAt));
    }

    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        var server = await _db.Servers.FindAsync(new object[] { id }, ct);
        if (server is null) return NotFound();

        var role = await GetClusterRoleAsync(server.ClusterId, ct);
        if (role is null || role > ClusterRole.Admin) return Forbid();

        // Clean up related data
        var certs = await _db.ServerCertificates.Where(c => c.ServerId == id).ToListAsync(ct);
        _db.ServerCertificates.RemoveRange(certs);

        var otps = await _db.EnrollmentOtps.Where(o => o.ServerId == id).ToListAsync(ct);
        _db.EnrollmentOtps.RemoveRange(otps);

        var incidents = await _db.Incidents.Where(i => i.ServerId == id).ToListAsync(ct);
        var incidentIds = incidents.Select(i => i.Id).ToList();
        var events = await _db.IncidentEvents.Where(e => incidentIds.Contains(e.IncidentId)).ToListAsync(ct);
        _db.IncidentEvents.RemoveRange(events);
        _db.Incidents.RemoveRange(incidents);

        _db.Servers.Remove(server);
        await _db.SaveChangesAsync(ct);

        return NoContent();
    }

    [HttpPost("{clusterId:guid}/generate-otp")]
    public async Task<ActionResult<GenerateOtpResponse>> GenerateJoinOtp(Guid clusterId, CancellationToken ct)
    {
        var cluster = await _db.Clusters.FindAsync(new object[] { clusterId }, ct);
        if (cluster is null) return NotFound(new { error = "Cluster not found" });

        var role = await GetClusterRoleAsync(clusterId, ct);
        if (role is null || role > ClusterRole.Admin) return Forbid();

        var otp = GenerateOtp();
        var otpHash = HashOtp(otp);

        var enrollment = new EnrollmentOtp
        {
            Id = Guid.NewGuid(),
            ClusterId = clusterId,
            OtpHash = otpHash,
            Type = OtpType.Join,
            ExpiresAt = DateTime.UtcNow.AddMinutes(10)
        };

        _db.EnrollmentOtps.Add(enrollment);
        await _db.SaveChangesAsync(ct);

        return Ok(new GenerateOtpResponse(otp, enrollment.ExpiresAt, null));
    }

    [HttpPost("{serverId:guid}/reconnect-otp")]
    public async Task<ActionResult<GenerateOtpResponse>> GenerateReconnectOtp(Guid serverId, CancellationToken ct)
    {
        var server = await _db.Servers.FindAsync(new object[] { serverId }, ct);
        if (server is null) return NotFound(new { error = "Server not found" });

        var role = await GetClusterRoleAsync(server.ClusterId, ct);
        if (role is null || role > ClusterRole.Admin) return Forbid();

        var otp = GenerateOtp();
        var otpHash = HashOtp(otp);

        var enrollment = new EnrollmentOtp
        {
            Id = Guid.NewGuid(),
            ClusterId = server.ClusterId,
            ServerId = serverId,
            OtpHash = otpHash,
            Type = OtpType.Reconnect,
            ExpiresAt = DateTime.UtcNow.AddMinutes(10)
        };

        _db.EnrollmentOtps.Add(enrollment);
        await _db.SaveChangesAsync(ct);

        return Ok(new GenerateOtpResponse(otp, enrollment.ExpiresAt, serverId));
    }

    private static string GenerateOtp()
    {
        return RandomNumberGenerator.GetInt32(100000, 1000000).ToString();
    }

    private static string HashOtp(string otp)
    {
        var bytes = System.Text.Encoding.UTF8.GetBytes(otp);
        var hash = SHA256.HashData(bytes);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}
