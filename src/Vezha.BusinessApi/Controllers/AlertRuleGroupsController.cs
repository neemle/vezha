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
[Route("api/alert-rule-groups")]
[Authorize]
public class AlertRuleGroupsController : ControllerBase
{
    private readonly IBusinessDbContext _db;
    private readonly IAuditService _audit;

    public AlertRuleGroupsController(IBusinessDbContext db, IAuditService audit)
    {
        _db = db;
        _audit = audit;
    }

    private Guid GetUserId() =>
        Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);

    private bool IsPlatformAdmin() =>
        User.FindFirstValue("is_platform_admin") == "true";

    private async Task<ClusterRole?> GetClusterRoleAsync(
        Guid clusterId, CancellationToken ct)
    {
        var userId = GetUserId();
        if (IsPlatformAdmin()) return ClusterRole.Owner;
        var isOwner = await _db.Clusters
            .AnyAsync(c => c.Id == clusterId && c.OwnerId == userId, ct);
        if (isOwner) return ClusterRole.Owner;
        var grant = await _db.ClusterAccessGrants
            .FirstOrDefaultAsync(
                g => g.ClusterId == clusterId && g.UserId == userId, ct);
        return grant?.Role;
    }

    private AlertRuleGroupResponse ToResponse(AlertRuleGroup g) =>
        new(g.Id, g.UserId, g.ClusterId, g.Name,
            g.CooldownSeconds, g.ChannelsJson, g.CreatedAt,
            g.Rules.Select(ToRuleResponse).ToList());

    private static AlertRuleResponse ToRuleResponse(AlertRule r) =>
        new(r.Id, r.UserId, r.ClusterId, r.MetricKey,
            r.DimensionFilterJson, r.Comparator.ToString(),
            r.WarnEnabled, r.WarnThreshold, r.CritEnabled,
            r.CritThreshold, r.CooldownSeconds, r.ChannelsJson,
            r.CreatedAt, r.TargetUserId, r.GroupId);

    [HttpGet("cluster/{clusterId:guid}")]
    public async Task<ActionResult<List<AlertRuleGroupResponse>>> GetByCluster(
        Guid clusterId, CancellationToken ct)
    {
        var role = await GetClusterRoleAsync(clusterId, ct);
        if (role is null) return Forbid();

        var userId = GetUserId();
        IQueryable<AlertRuleGroup> query = _db.AlertRuleGroups
            .Include(g => g.Rules)
            .Where(g => g.ClusterId == clusterId);

        if (role is not (ClusterRole.Owner or ClusterRole.Admin))
            query = query.Where(g => g.UserId == userId);

        var groups = await query.ToListAsync(ct);
        return Ok(groups.Select(ToResponse).ToList());
    }

    [HttpGet("{id:guid}")]
    public async Task<ActionResult<AlertRuleGroupResponse>> GetById(
        Guid id, CancellationToken ct)
    {
        var group = await _db.AlertRuleGroups
            .Include(g => g.Rules)
            .FirstOrDefaultAsync(g => g.Id == id, ct);
        if (group is null) return NotFound();

        var role = await GetClusterRoleAsync(group.ClusterId, ct);
        if (role is null) return Forbid();

        var userId = GetUserId();
        if (role is not (ClusterRole.Owner or ClusterRole.Admin)
            && group.UserId != userId)
            return NotFound();

        return Ok(ToResponse(group));
    }

    [HttpPost]
    public async Task<ActionResult<AlertRuleGroupResponse>> Create(
        [FromBody] CreateAlertRuleGroupRequest request,
        CancellationToken ct)
    {
        var userId = GetUserId();
        var role = await GetClusterRoleAsync(request.ClusterId, ct);
        if (role is null || role > ClusterRole.Manager)
            return Forbid();

        var group = new AlertRuleGroup
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            ClusterId = request.ClusterId,
            Name = request.Name,
            CooldownSeconds = request.CooldownSeconds ?? 300,
            ChannelsJson = request.ChannelsJson,
            CreatedAt = DateTime.UtcNow
        };

        _db.AlertRuleGroups.Add(group);
        await _db.SaveChangesAsync(ct);

        await _audit.AppendAsync(
            group.ClusterId, ActorType.User, userId.ToString(),
            AuditAction.RuleGroupCreate, "AlertRuleGroup",
            group.Id.ToString(), ct: ct);

        group.Rules = new List<AlertRule>();
        return CreatedAtAction(
            nameof(GetById), new { id = group.Id },
            ToResponse(group));
    }

    [HttpPut("{id:guid}")]
    public async Task<ActionResult<AlertRuleGroupResponse>> Update(
        Guid id, [FromBody] UpdateAlertRuleGroupRequest request,
        CancellationToken ct)
    {
        var userId = GetUserId();
        var group = await _db.AlertRuleGroups
            .Include(g => g.Rules)
            .FirstOrDefaultAsync(g => g.Id == id, ct);
        if (group is null) return NotFound();

        var role = await GetClusterRoleAsync(group.ClusterId, ct);
        if (role is ClusterRole.Owner or ClusterRole.Admin) { }
        else if (group.UserId == userId) { }
        else return NotFound();

        if (request.Name is not null) group.Name = request.Name;
        if (request.CooldownSeconds.HasValue)
            group.CooldownSeconds = request.CooldownSeconds.Value;
        if (request.ChannelsJson is not null)
            group.ChannelsJson = request.ChannelsJson;

        await _db.SaveChangesAsync(ct);

        await _audit.AppendAsync(
            group.ClusterId, ActorType.User, userId.ToString(),
            AuditAction.RuleGroupUpdate, "AlertRuleGroup",
            group.Id.ToString(), ct: ct);

        return Ok(ToResponse(group));
    }

    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(
        Guid id, CancellationToken ct)
    {
        var userId = GetUserId();
        var group = await _db.AlertRuleGroups
            .Include(g => g.Rules)
            .FirstOrDefaultAsync(g => g.Id == id, ct);
        if (group is null) return NotFound();

        var role = await GetClusterRoleAsync(group.ClusterId, ct);
        if (role is ClusterRole.Owner or ClusterRole.Admin) { }
        else if (group.UserId == userId) { }
        else return NotFound();

        // Detach rules from group before deleting
        foreach (var rule in group.Rules)
            rule.GroupId = null;

        _db.AlertRuleGroups.Remove(group);
        await _db.SaveChangesAsync(ct);

        await _audit.AppendAsync(
            group.ClusterId, ActorType.User, userId.ToString(),
            AuditAction.RuleGroupDelete, "AlertRuleGroup",
            id.ToString(), ct: ct);

        return NoContent();
    }
}
