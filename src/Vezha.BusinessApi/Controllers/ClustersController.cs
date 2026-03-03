using System.Security.Claims;
using System.Text.Json;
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
public class ClustersController : ControllerBase
{
    private static readonly HashSet<string> ValidChartIds = new(StringComparer.Ordinal)
    {
        "cpu", "cpu_cores", "cpu_iowait", "mem", "mem_pct", "net",
        "disk_throughput", "disk_iops", "fs", "fs_pct", "ssl", "license"
    };

    private readonly IBusinessDbContext _db;
    private readonly IAuditService _audit;
    private readonly IAlertWindowService _alertWindowService;

    public ClustersController(IBusinessDbContext db, IAuditService audit, IAlertWindowService alertWindowService)
    {
        _db = db;
        _audit = audit;
        _alertWindowService = alertWindowService;
    }

    private Guid GetUserId() => Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
    private bool IsPlatformAdmin() => User.FindFirstValue("is_platform_admin") == "true";

    private async Task<ClusterRole?> GetClusterRoleAsync(Guid clusterId, CancellationToken ct)
    {
        var userId = GetUserId();
        var isOwner = await _db.Clusters.AnyAsync(c => c.Id == clusterId && c.OwnerId == userId, ct);
        if (isOwner) return ClusterRole.Owner;

        var grant = await _db.ClusterAccessGrants
            .FirstOrDefaultAsync(g => g.ClusterId == clusterId && g.UserId == userId, ct);
        return grant?.Role;
    }

    private static string[]? DeserializeCharts(string? json)
    {
        if (json is null) return null;
        return JsonSerializer.Deserialize<string[]>(json);
    }

    [HttpGet]
    public async Task<ActionResult<List<ClusterResponse>>> GetAll([FromQuery] string? search, CancellationToken ct)
    {
        var userId = GetUserId();
        var query = _db.ClusterAccessGrants
            .Where(g => g.UserId == userId)
            .Select(g => g.Cluster);

        if (!string.IsNullOrWhiteSpace(search))
            query = query.Where(c => c.Name.Contains(search));

        var entities = await query.ToListAsync(ct);

        var clusters = entities
            .Select(c => new ClusterResponse(c.Id, c.OwnerId, c.Name, c.OfflineThresholdSeconds, c.CreatedAt, DeserializeCharts(c.SelectedChartsJson)))
            .ToList();

        return Ok(clusters);
    }

    [HttpGet("{id:guid}/my-role")]
    public async Task<IActionResult> GetMyRole(Guid id, CancellationToken ct)
    {
        var userId = GetUserId();
        var isPlatformAdmin = IsPlatformAdmin();
        var role = await GetClusterRoleAsync(id, ct);

        if (role is null && !isPlatformAdmin) return Forbid();

        return Ok(new { role = role?.ToString(), isPlatformAdmin });
    }

    [HttpGet("{id:guid}")]
    public async Task<ActionResult<ClusterResponse>> GetById(Guid id, CancellationToken ct)
    {
        var role = await GetClusterRoleAsync(id, ct);
        if (role is null && !IsPlatformAdmin()) return Forbid();

        var c = await _db.Clusters.FindAsync(new object[] { id }, ct);
        if (c is null) return NotFound();

        return Ok(new ClusterResponse(c.Id, c.OwnerId, c.Name, c.OfflineThresholdSeconds, c.CreatedAt, DeserializeCharts(c.SelectedChartsJson)));
    }

    [HttpPost]
    public async Task<ActionResult<ClusterResponse>> Create([FromBody] CreateClusterRequest request, CancellationToken ct)
    {
        var userId = GetUserId();

        var cluster = new Cluster
        {
            Id = Guid.NewGuid(),
            OwnerId = userId,
            Name = request.Name,
            OfflineThresholdSeconds = request.OfflineThresholdSeconds ?? 60,
            CreatedAt = DateTime.UtcNow
        };

        _db.Clusters.Add(cluster);

        // Creator becomes Owner
        var grant = new ClusterAccessGrant
        {
            Id = Guid.NewGuid(),
            ClusterId = cluster.Id,
            UserId = userId,
            Role = ClusterRole.Owner,
            CreatedAt = DateTime.UtcNow
        };

        _db.ClusterAccessGrants.Add(grant);
        await _db.SaveChangesAsync(ct);

        await _audit.AppendAsync(
            cluster.Id, ActorType.User, userId.ToString(),
            AuditAction.ClusterCreate, "Cluster", cluster.Id.ToString(),
            ct: ct);

        return CreatedAtAction(nameof(GetById), new { id = cluster.Id },
            new ClusterResponse(cluster.Id, cluster.OwnerId, cluster.Name, cluster.OfflineThresholdSeconds, cluster.CreatedAt, DeserializeCharts(cluster.SelectedChartsJson)));
    }

    [HttpPut("{id:guid}")]
    public async Task<ActionResult<ClusterResponse>> Update(Guid id, [FromBody] UpdateClusterRequest request, CancellationToken ct)
    {
        var role = await GetClusterRoleAsync(id, ct);
        if (role is null || role > ClusterRole.Admin) return Forbid();

        var cluster = await _db.Clusters.FindAsync(new object[] { id }, ct);
        if (cluster is null) return NotFound();

        if (request.Name is not null) cluster.Name = request.Name;
        if (request.OfflineThresholdSeconds.HasValue) cluster.OfflineThresholdSeconds = request.OfflineThresholdSeconds.Value;
        if (request.MetricWindowConfigJson is not null) cluster.MetricWindowConfigJson = request.MetricWindowConfigJson;

        if (request.SelectedCharts is not null)
        {
            var invalid = request.SelectedCharts.Where(id => !ValidChartIds.Contains(id)).ToList();
            if (invalid.Count > 0)
                return BadRequest(new { error = $"Invalid chart ids: {string.Join(", ", invalid)}" });

            cluster.SelectedChartsJson = JsonSerializer.Serialize(request.SelectedCharts);
        }

        await _db.SaveChangesAsync(ct);

        if (request.MetricWindowConfigJson is not null)
            await _alertWindowService.SyncMetricWindowConfigAsync(id, cluster.MetricWindowConfigJson, ct);

        await _audit.AppendAsync(
            id, ActorType.User, GetUserId().ToString(),
            AuditAction.ClusterUpdate, "Cluster", id.ToString(),
            ct: ct);

        return Ok(new ClusterResponse(cluster.Id, cluster.OwnerId, cluster.Name, cluster.OfflineThresholdSeconds, cluster.CreatedAt, DeserializeCharts(cluster.SelectedChartsJson)));
    }

    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        var role = await GetClusterRoleAsync(id, ct);
        if (role is null || role != ClusterRole.Owner) return Forbid();

        var cluster = await _db.Clusters.FindAsync(new object[] { id }, ct);
        if (cluster is null) return NotFound();

        var hasServers = await _db.Servers.AnyAsync(s => s.ClusterId == id, ct);
        if (hasServers)
            return Conflict(new { error = "Cannot delete cluster with existing servers. Remove all servers first." });

        // Cascade delete related data
        var grants = await _db.ClusterAccessGrants.Where(g => g.ClusterId == id).ToListAsync(ct);
        _db.ClusterAccessGrants.RemoveRange(grants);

        var invitations = await _db.ClusterInvitations.Where(i => i.ClusterId == id).ToListAsync(ct);
        _db.ClusterInvitations.RemoveRange(invitations);

        var rules = await _db.AlertRules.Where(r => r.ClusterId == id).ToListAsync(ct);
        _db.AlertRules.RemoveRange(rules);

        var incidents = await _db.Incidents.Where(i => i.ClusterId == id).ToListAsync(ct);
        var incidentIds = incidents.Select(i => i.Id).ToList();
        var events = await _db.IncidentEvents.Where(e => incidentIds.Contains(e.IncidentId)).ToListAsync(ct);
        _db.IncidentEvents.RemoveRange(events);
        _db.Incidents.RemoveRange(incidents);

        _db.Clusters.Remove(cluster);
        await _db.SaveChangesAsync(ct);

        await _audit.AppendAsync(
            id, ActorType.User, GetUserId().ToString(),
            AuditAction.ConfigChange, "Cluster", id.ToString(),
            ct: ct);

        return NoContent();
    }

    [HttpPost("{id:guid}/members")]
    public async Task<IActionResult> AddMember(Guid id, [FromBody] AddClusterMemberRequest request, CancellationToken ct)
    {
        var cluster = await _db.Clusters.FindAsync(new object[] { id }, ct);
        if (cluster is null) return NotFound();

        var callerRole = await GetClusterRoleAsync(id, ct);
        if (callerRole is null || callerRole > ClusterRole.Admin) return Forbid();

        if (!Enum.TryParse<ClusterRole>(request.Role, true, out var role))
            return BadRequest(new { error = "Invalid role" });

        if (role < callerRole) return Forbid(); // cannot grant higher role than own

        // Lookup user by email
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Email == request.Email, ct);

        if (user is not null)
        {
            // User exists — create grant directly
            var existing = await _db.ClusterAccessGrants
                .FirstOrDefaultAsync(g => g.ClusterId == id && g.UserId == user.Id, ct);
            if (existing is not null) return Conflict(new { error = "User already has access" });

            var grant = new ClusterAccessGrant
            {
                Id = Guid.NewGuid(),
                ClusterId = id,
                UserId = user.Id,
                Role = role,
                CreatedAt = DateTime.UtcNow
            };

            _db.ClusterAccessGrants.Add(grant);
            await _db.SaveChangesAsync(ct);

            await _audit.AppendAsync(
                id, ActorType.User, GetUserId().ToString(),
                AuditAction.ClusterUpdate, "ClusterAccessGrant",
                user.Id.ToString(), ct: ct);

            return Ok();
        }
        else
        {
            // User doesn't exist — create invitation
            var existingInvite = await _db.ClusterInvitations
                .FirstOrDefaultAsync(i => i.ClusterId == id && i.Email == request.Email, ct);
            if (existingInvite is not null) return Conflict(new { error = "Invitation already pending for this email" });

            var invitation = new ClusterInvitation
            {
                Id = Guid.NewGuid(),
                ClusterId = id,
                Email = request.Email,
                Role = role,
                InvitedByUserId = GetUserId(),
                CreatedAt = DateTime.UtcNow
            };

            _db.ClusterInvitations.Add(invitation);
            await _db.SaveChangesAsync(ct);

            await _audit.AppendAsync(
                id, ActorType.User, GetUserId().ToString(),
                AuditAction.ClusterUpdate, "ClusterInvitation",
                invitation.Id.ToString(), ct: ct);

            return Ok(new { invited = true });
        }
    }

    [HttpGet("{id:guid}/members")]
    public async Task<ActionResult<List<ClusterMemberResponse>>> GetMembers(Guid id, CancellationToken ct)
    {
        var role = await GetClusterRoleAsync(id, ct);
        if (role is null && !IsPlatformAdmin()) return Forbid();

        var members = await _db.ClusterAccessGrants
            .Where(g => g.ClusterId == id)
            .Join(_db.Users, g => g.UserId, u => u.Id, (g, u) => new ClusterMemberResponse(
                u.Id, u.Email, u.Name, g.Role.ToString(), g.CreatedAt))
            .ToListAsync(ct);

        return Ok(members);
    }

    [HttpGet("{id:guid}/invitations")]
    public async Task<ActionResult<List<ClusterInvitationResponse>>> GetInvitations(Guid id, CancellationToken ct)
    {
        var role = await GetClusterRoleAsync(id, ct);
        if (role is null || role > ClusterRole.Admin) return Forbid();

        var invitations = await _db.ClusterInvitations
            .Where(i => i.ClusterId == id)
            .Select(i => new ClusterInvitationResponse(i.Id, i.ClusterId, i.Email, i.Role.ToString(), i.InvitedByUserId, i.CreatedAt))
            .ToListAsync(ct);

        return Ok(invitations);
    }

    [HttpDelete("{id:guid}/invitations/{invitationId:guid}")]
    public async Task<IActionResult> CancelInvitation(Guid id, Guid invitationId, CancellationToken ct)
    {
        var role = await GetClusterRoleAsync(id, ct);
        if (role is null || role > ClusterRole.Admin) return Forbid();

        var invitation = await _db.ClusterInvitations
            .FirstOrDefaultAsync(i => i.Id == invitationId && i.ClusterId == id, ct);
        if (invitation is null) return NotFound();

        _db.ClusterInvitations.Remove(invitation);
        await _db.SaveChangesAsync(ct);

        return NoContent();
    }

    [HttpPut("{id:guid}/invitations/{invitationId:guid}")]
    public async Task<ActionResult<ClusterInvitationResponse>> UpdateInvitation(
        Guid id, Guid invitationId,
        [FromBody] UpdateClusterInvitationRequest request,
        CancellationToken ct)
    {
        var callerRole = await GetClusterRoleAsync(id, ct);
        if (callerRole is null || callerRole > ClusterRole.Admin)
            return Forbid();

        if (!Enum.TryParse<ClusterRole>(request.Role, true, out var newRole))
            return BadRequest(new { error = "Invalid role" });

        if (newRole < callerRole)
            return Forbid();

        var invitation = await _db.ClusterInvitations
            .FirstOrDefaultAsync(
                i => i.Id == invitationId && i.ClusterId == id, ct);
        if (invitation is null) return NotFound();

        invitation.Role = newRole;
        await _db.SaveChangesAsync(ct);

        await _audit.AppendAsync(
            id, ActorType.User, GetUserId().ToString(),
            AuditAction.ClusterUpdate, "ClusterInvitation",
            invitationId.ToString(), ct: ct);

        return Ok(new ClusterInvitationResponse(
            invitation.Id, invitation.ClusterId,
            invitation.Email, invitation.Role.ToString(),
            invitation.InvitedByUserId, invitation.CreatedAt));
    }

    [HttpDelete("{id:guid}/members/{userId:guid}")]
    public async Task<IActionResult> RemoveMember(Guid id, Guid userId, CancellationToken ct)
    {
        var callerRole = await GetClusterRoleAsync(id, ct);
        if (callerRole is null || callerRole > ClusterRole.Admin) return Forbid();

        var grant = await _db.ClusterAccessGrants
            .FirstOrDefaultAsync(g => g.ClusterId == id && g.UserId == userId, ct);
        if (grant is null) return NotFound();

        // Owner cannot remove themselves
        if (grant.UserId == GetUserId() && grant.Role == ClusterRole.Owner)
            return Problem(statusCode: 403, detail: "Owner cannot remove themselves");

        if (grant.Role <= callerRole && grant.UserId != GetUserId()) return Forbid();

        _db.ClusterAccessGrants.Remove(grant);
        await _db.SaveChangesAsync(ct);

        await _audit.AppendAsync(
            id, ActorType.User, GetUserId().ToString(),
            AuditAction.ClusterUpdate, "ClusterAccessGrant",
            userId.ToString(), ct: ct);

        return NoContent();
    }
}
