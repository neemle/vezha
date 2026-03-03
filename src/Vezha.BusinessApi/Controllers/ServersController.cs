using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using StackExchange.Redis;
using Vezha.BusinessApi.Dtos;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Vezha.Proto.V1;
using ClusterRole = Vezha.Domain.Enums.ClusterRole;
using IngestMode = Vezha.Domain.Enums.IngestMode;

namespace Vezha.BusinessApi.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize]
public class ServersController : ControllerBase
{
    private readonly IBusinessDbContext _db;
    private readonly IAuditService _audit;
    private readonly IConnectionMultiplexer _redis;
    private readonly ICommandPublisher _commandPublisher;

    public ServersController(
        IBusinessDbContext db,
        IAuditService audit,
        IConnectionMultiplexer redis,
        ICommandPublisher commandPublisher)
    {
        _db = db;
        _audit = audit;
        _redis = redis;
        _commandPublisher = commandPublisher;
    }

    private Guid GetUserId() => Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
    private bool IsPlatformAdmin() => User.FindFirstValue("is_platform_admin") == "true";

    private async Task<Domain.Enums.ClusterRole?> GetClusterRoleAsync(Guid clusterId, CancellationToken ct)
    {
        var userId = GetUserId();
        var isOwner = await _db.Clusters.AnyAsync(c => c.Id == clusterId && c.OwnerId == userId, ct);
        if (isOwner) return ClusterRole.Owner;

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

        var servers = await query.ToListAsync(ct);
        var serverIds = servers.Select(s => s.Id).ToList();

        var customerLevel = await GetClusterCustomerLevelAsync(clusterId, ct);

        var activeAssignments = await _db.ServerLicenseAssignments
            .Include(a => a.License)
            .Where(a => serverIds.Contains(a.ServerId)
                && !a.IsPending
                && a.DeactivatedAt == null
                && a.License.PausedAt == null
                && a.License.DeletedAt == null)
            .ToListAsync(ct);

        var assignmentMap = activeAssignments
            .Where(a => a.License.IsActive)
            .GroupBy(a => a.ServerId)
            .ToDictionary(g => g.Key, g => g.Max(a => a.License.Level));

        var result = servers.Select(s =>
        {
            var level = assignmentMap.TryGetValue(s.Id, out var l)
                ? (Domain.Enums.LicenseLevel)Math.Max((int)l, (int)customerLevel)
                : customerLevel;
            return new ServerResponse(
                s.Id, s.ClusterId, s.Name, s.Hostname, s.Os,
                s.PinnedIp, s.PlatformPaused, s.IngestMode.ToString(),
                s.CreatedAt, level.ToString(), s.Alias);
        }).ToList();

        return Ok(result);
    }

    [HttpGet("{id:guid}")]
    public async Task<ActionResult<ServerResponse>> GetById(Guid id, CancellationToken ct)
    {
        var s = await _db.Servers
            .Include(sv => sv.Cluster)
                .ThenInclude(c => c.Owner)
                    .ThenInclude(u => u.Customer)
            .FirstOrDefaultAsync(sv => sv.Id == id, ct);
        if (s is null) return NotFound();

        var role = await GetClusterRoleAsync(s.ClusterId, ct);
        if (role is null && !IsPlatformAdmin()) return Forbid();

        var level = await GetEffectiveLicenseLevelAsync(id, s, ct);
        return Ok(new ServerResponse(s.Id, s.ClusterId, s.Name, s.Hostname, s.Os,
            s.PinnedIp, s.PlatformPaused, s.IngestMode.ToString(), s.CreatedAt,
            level.ToString(), s.Alias));
    }

    [HttpPut("{id:guid}")]
    public async Task<ActionResult<ServerResponse>> Update(Guid id, [FromBody] UpdateServerRequest request, CancellationToken ct)
    {
        var server = await _db.Servers
            .Include(s => s.Cluster).ThenInclude(c => c.Owner).ThenInclude(u => u.Customer)
            .FirstOrDefaultAsync(s => s.Id == id, ct);
        if (server is null) return NotFound();

        var role = await GetClusterRoleAsync(server.ClusterId, ct);
        if (role is null || role > ClusterRole.Admin) return Forbid();

        if (request.Name is not null) server.Name = request.Name;
        if (request.Alias is not null)
            server.Alias = request.Alias.Length == 0 ? null : request.Alias;
        if (request.IngestMode is not null)
        {
            if (!System.Enum.TryParse<IngestMode>(request.IngestMode, true, out var mode))
                return BadRequest(new { error = "Invalid ingest mode" });
            server.IngestMode = mode;
        }

        await _db.SaveChangesAsync(ct);

        await _audit.AppendAsync(
            server.ClusterId, ActorType.User, GetUserId().ToString(),
            AuditAction.ConfigChange, "Server", id.ToString(),
            ct: ct);

        var level = await GetEffectiveLicenseLevelAsync(id, server, ct);
        return Ok(new ServerResponse(server.Id, server.ClusterId, server.Name, server.Hostname, server.Os,
            server.PinnedIp, server.PlatformPaused, server.IngestMode.ToString(), server.CreatedAt,
            level.ToString(), server.Alias));
    }

    [HttpPut("{id:guid}/pause")]
    public async Task<ActionResult<ServerResponse>> TogglePause(Guid id, [FromBody] PauseServerRequest request, CancellationToken ct)
    {
        var server = await _db.Servers
            .Include(s => s.Cluster).ThenInclude(c => c.Owner).ThenInclude(u => u.Customer)
            .FirstOrDefaultAsync(s => s.Id == id, ct);
        if (server is null) return NotFound();

        var role = await GetClusterRoleAsync(server.ClusterId, ct);
        if (role is null || role > ClusterRole.Admin) return Forbid();

        server.PlatformPaused = request.PlatformPaused;
        await _db.SaveChangesAsync(ct);

        await _audit.AppendAsync(
            server.ClusterId, ActorType.User, GetUserId().ToString(),
            AuditAction.ConfigChange, "Server", id.ToString(),
            ct: ct);

        var level = await GetEffectiveLicenseLevelAsync(id, server, ct);
        return Ok(new ServerResponse(server.Id, server.ClusterId, server.Name, server.Hostname, server.Os,
            server.PinnedIp, server.PlatformPaused, server.IngestMode.ToString(), server.CreatedAt,
            level.ToString(), server.Alias));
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

        await _audit.AppendAsync(
            server.ClusterId, ActorType.User, GetUserId().ToString(),
            AuditAction.ConfigChange, "Server", id.ToString(),
            ct: ct);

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

        await _audit.AppendAsync(
            clusterId, ActorType.User, GetUserId().ToString(),
            AuditAction.Join, "EnrollmentOtp", enrollment.Id.ToString(),
            ct: ct);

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

        await _audit.AppendAsync(
            server.ClusterId, ActorType.User, GetUserId().ToString(),
            AuditAction.Reconnect, "EnrollmentOtp", enrollment.Id.ToString(),
            ct: ct);

        return Ok(new GenerateOtpResponse(otp, enrollment.ExpiresAt, serverId));
    }

    [HttpPost("cluster/{clusterId:guid}/{serverId:guid}/watches")]
    public async Task<ActionResult<WatchResponse>> CreateWatch(
        Guid clusterId,
        Guid serverId,
        [FromBody] CreateWatchRequest request,
        CancellationToken ct)
    {
        var server = await _db.Servers.FindAsync(new object[] { serverId }, ct);
        if (server is null || server.ClusterId != clusterId)
            return NotFound(new { error = "Server not found" });

        var role = await GetClusterRoleAsync(clusterId, ct);
        if (role is null && !IsPlatformAdmin()) return Forbid();

        if (!System.Enum.TryParse<ProcessGroupKind>(request.GroupKind, true, out _))
            return BadRequest(new { error = "Invalid group_kind" });

        var ttl = Math.Clamp(request.TtlSeconds, 10, 1800);
        var watchId = Guid.NewGuid().ToString("N");
        var expiresAt = DateTime.UtcNow.AddSeconds(ttl);

        var watchData = JsonSerializer.Serialize(new
        {
            watch_id = watchId,
            group_kind = request.GroupKind,
            group_id = request.GroupId,
            include_children = request.IncludeChildren,
            expires_at = expiresAt
        });

        var db = _redis.GetDatabase();
        var key = $"watch:{serverId}:{watchId}";
        await db.StringSetAsync(key, watchData, TimeSpan.FromSeconds(ttl));

        await PushWatchConfigUpdateAsync(serverId, ct);

        await _audit.AppendAsync(
            clusterId, ActorType.User, GetUserId().ToString(),
            AuditAction.ConfigChange, "Watch", watchId,
            metadataJson: watchData, ct: ct);

        return Ok(new WatchResponse(
            watchId, request.GroupKind, request.GroupId,
            request.IncludeChildren, expiresAt));
    }

    [HttpGet("cluster/{clusterId:guid}/{serverId:guid}/watches")]
    public async Task<ActionResult<List<WatchResponse>>> ListWatches(
        Guid clusterId,
        Guid serverId,
        CancellationToken ct)
    {
        var server = await _db.Servers.FindAsync(new object[] { serverId }, ct);
        if (server is null || server.ClusterId != clusterId)
            return NotFound(new { error = "Server not found" });

        var role = await GetClusterRoleAsync(clusterId, ct);
        if (role is null && !IsPlatformAdmin()) return Forbid();

        var watches = await LoadActiveWatchesAsync(serverId);
        return Ok(watches);
    }

    [HttpDelete("cluster/{clusterId:guid}/{serverId:guid}/watches/{watchId}")]
    public async Task<IActionResult> DeleteWatch(
        Guid clusterId,
        Guid serverId,
        string watchId,
        CancellationToken ct)
    {
        var server = await _db.Servers.FindAsync(new object[] { serverId }, ct);
        if (server is null || server.ClusterId != clusterId)
            return NotFound(new { error = "Server not found" });

        var role = await GetClusterRoleAsync(clusterId, ct);
        if (role is null && !IsPlatformAdmin()) return Forbid();

        var db = _redis.GetDatabase();
        var key = $"watch:{serverId}:{watchId}";
        await db.KeyDeleteAsync(key);

        await PushWatchConfigUpdateAsync(serverId, ct);
        return NoContent();
    }

    private async Task PushWatchConfigUpdateAsync(
        Guid serverId,
        CancellationToken ct)
    {
        var watches = await LoadActiveWatchesAsync(serverId);

        var topn = int.Parse(
            Environment.GetEnvironmentVariable("VEZHA_TOPN_DEFAULT") ?? "50");

        var config = new MetricConfig { TopnSize = topn };
        foreach (var w in watches)
        {
            var kind = System.Enum.TryParse<ProcessGroupKind>(w.GroupKind, true, out var k)
                ? k
                : ProcessGroupKind.Unspecified;
            config.Watches.Add(new ProcessWatch
            {
                WatchId = w.WatchId,
                GroupKind = kind,
                GroupId = w.GroupId,
                IncludeChildren = w.IncludeChildren,
                ExpiresAt = Timestamp.FromDateTime(
                    DateTime.SpecifyKind(w.ExpiresAt, DateTimeKind.Utc))
            });
        }

        var msg = new ServerToAgent
        {
            ConfigUpdate = new ConfigUpdate { MetricConfig = config }
        };

        await _commandPublisher.PublishCommandAsync(
            serverId, msg.ToByteArray(), ct);
    }

    private async Task<List<WatchResponse>> LoadActiveWatchesAsync(Guid serverId)
    {
        var db = _redis.GetDatabase();
        var server = _redis.GetServer(_redis.GetEndPoints()[0]);
        var pattern = $"watch:{serverId}:*";
        var result = new List<WatchResponse>();

        await foreach (var key in server.KeysAsync(pattern: pattern))
        {
            var json = await db.StringGetAsync(key);
            if (!json.HasValue) continue;

            using var doc = JsonDocument.Parse((string)json!);
            var root = doc.RootElement;
            result.Add(new WatchResponse(
                root.GetProperty("watch_id").GetString()!,
                root.GetProperty("group_kind").GetString()!,
                root.GetProperty("group_id").GetString()!,
                root.GetProperty("include_children").GetBoolean(),
                root.GetProperty("expires_at").GetDateTime()));
        }

        return result;
    }

    // ── Server license assignment (user-facing) ──

    [HttpGet("{serverId:guid}/license-assignments")]
    public async Task<ActionResult<List<ServerLicenseAssignmentResponse>>>
        GetLicenseAssignments(Guid serverId, CancellationToken ct)
    {
        var server = await _db.Servers.FindAsync(new object[] { serverId }, ct);
        if (server is null) return NotFound();

        var role = await GetClusterRoleAsync(server.ClusterId, ct);
        if (role is null && !IsPlatformAdmin()) return Forbid();

        var assignments = await _db.ServerLicenseAssignments
            .Include(a => a.License)
            .Where(a => a.ServerId == serverId && a.License.DeletedAt == null)
            .OrderByDescending(a => a.ActivatesAt)
            .Select(a => new ServerLicenseAssignmentResponse(
                a.Id, a.ServerId, a.LicenseId,
                a.ActivatesAt, a.DeactivatedAt, a.IsPending,
                a.License.Level.ToString(),
                a.License.DurationMonths,
                a.License.EndDate))
            .ToListAsync(ct);

        return Ok(assignments);
    }

    [HttpPost("{serverId:guid}/license-assignments")]
    public async Task<ActionResult<ServerLicenseAssignmentResponse>>
        AssignLicense(
            Guid serverId,
            [FromBody] AssignLicenseRequest request,
            CancellationToken ct)
    {
        var server = await _db.Servers
            .Include(s => s.Cluster)
            .FirstOrDefaultAsync(s => s.Id == serverId, ct);
        if (server is null) return NotFound();

        var role = await GetClusterRoleAsync(server.ClusterId, ct);
        if (role is null || role > ClusterRole.Admin) return Forbid();

        var license = await _db.Licenses
            .FindAsync(new object[] { request.LicenseId }, ct);
        if (license is null)
            return BadRequest(new { error = "License not found" });

        if (license.CustomerId != server.Cluster.OwnerId)
        {
            var owner = await _db.Users
                .FindAsync(new object[] { server.Cluster.OwnerId }, ct);
            if (owner is null || owner.CustomerId != license.CustomerId)
                return BadRequest(new { error = "License does not belong to this server's customer" });
        }

        var tomorrow = DateOnly.FromDateTime(DateTime.UtcNow).AddDays(1);

        var pending = await _db.ServerLicenseAssignments
            .Where(a => a.ServerId == serverId && a.IsPending)
            .ToListAsync(ct);
        foreach (var p in pending)
            p.DeactivatedAt = DateOnly.FromDateTime(DateTime.UtcNow);

        var assignment = new ServerLicenseAssignment
        {
            Id = Guid.NewGuid(),
            ServerId = serverId,
            LicenseId = request.LicenseId,
            ActivatesAt = tomorrow,
            IsPending = true
        };

        _db.ServerLicenseAssignments.Add(assignment);
        await _db.SaveChangesAsync(ct);

        return CreatedAtAction(
            nameof(GetLicenseAssignments),
            new { serverId },
            new ServerLicenseAssignmentResponse(
                assignment.Id, assignment.ServerId,
                assignment.LicenseId, assignment.ActivatesAt,
                assignment.DeactivatedAt, assignment.IsPending,
                license.Level.ToString(),
                license.DurationMonths,
                license.EndDate));
    }

    [HttpGet("{serverId:guid}/license-log")]
    public async Task<ActionResult<List<DailyLicenseLogResponse>>>
        GetLicenseLog(
            Guid serverId,
            [FromQuery] DateOnly? from,
            [FromQuery] DateOnly? to,
            CancellationToken ct)
    {
        var server = await _db.Servers.FindAsync(new object[] { serverId }, ct);
        if (server is null) return NotFound();

        var role = await GetClusterRoleAsync(server.ClusterId, ct);
        if (role is null && !IsPlatformAdmin()) return Forbid();

        var query = _db.DailyLicenseLogs
            .Where(l => l.ServerId == serverId);

        if (from.HasValue)
            query = query.Where(l => l.Date >= from.Value);
        if (to.HasValue)
            query = query.Where(l => l.Date <= to.Value);

        var logs = await query
            .OrderByDescending(l => l.Date)
            .Select(l => new DailyLicenseLogResponse(
                l.Id, l.ServerId, server.Name,
                l.LicenseId, l.Date, l.Level.ToString()))
            .ToListAsync(ct);

        return Ok(logs);
    }

    private async Task<Domain.Enums.LicenseLevel> GetClusterCustomerLevelAsync(
        Guid clusterId, CancellationToken ct)
    {
        var cluster = await _db.Clusters
            .Include(c => c.Owner)
                .ThenInclude(u => u.Customer)
            .FirstOrDefaultAsync(c => c.Id == clusterId, ct);

        return cluster?.Owner.Customer.EffectiveLicenseLevel
            ?? Domain.Enums.LicenseLevel.Level360;
    }

    private async Task<Domain.Enums.LicenseLevel> GetEffectiveLicenseLevelAsync(
        Guid serverId, Server server, CancellationToken ct)
    {
        var assignments = await _db.ServerLicenseAssignments
            .Include(a => a.License)
            .Where(a =>
                a.ServerId == serverId
                && !a.IsPending
                && a.DeactivatedAt == null
                && a.License.PausedAt == null
                && a.License.DeletedAt == null)
            .ToListAsync(ct);

        var assignmentLevel = assignments
            .Where(a => a.License.IsActive)
            .Select(a => a.License.Level)
            .DefaultIfEmpty(Domain.Enums.LicenseLevel.Unspecified)
            .Max();
        var customerLevel = server.Cluster.Owner.Customer
            .EffectiveLicenseLevel;
        return (Domain.Enums.LicenseLevel)Math.Max(
            (int)assignmentLevel, (int)customerLevel);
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
