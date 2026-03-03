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
[Route("api/alert-rules")]
[Authorize]
public class AlertRulesController : ControllerBase
{
    private readonly IBusinessDbContext _db;
    private readonly IAuditService _audit;

    public AlertRulesController(IBusinessDbContext db, IAuditService audit)
    {
        _db = db;
        _audit = audit;
    }

    private Guid GetUserId() => Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
    private bool IsPlatformAdmin() => User.FindFirstValue("is_platform_admin") == "true";

    private async Task<ClusterRole?> GetClusterRoleAsync(Guid clusterId, CancellationToken ct)
    {
        var userId = GetUserId();

        // Platform admin gets Owner-level access
        if (IsPlatformAdmin()) return ClusterRole.Owner;

        // Cluster owner gets Owner role even without explicit grant
        var isOwner = await _db.Clusters.AnyAsync(c => c.Id == clusterId && c.OwnerId == userId, ct);
        if (isOwner) return ClusterRole.Owner;

        var grant = await _db.ClusterAccessGrants
            .FirstOrDefaultAsync(g => g.ClusterId == clusterId && g.UserId == userId, ct);
        return grant?.Role;
    }

    private static AlertRuleResponse ToResponse(AlertRule r) =>
        new(r.Id, r.UserId, r.ClusterId, r.MetricKey,
            r.DimensionFilterJson, r.Comparator.ToString(), r.WarnEnabled, r.WarnThreshold,
            r.CritEnabled, r.CritThreshold, r.CooldownSeconds, r.ChannelsJson, r.CreatedAt,
            r.TargetUserId, r.GroupId);

    [HttpGet]
    public async Task<ActionResult<List<AlertRuleResponse>>> GetMyRules(CancellationToken ct)
    {
        var userId = GetUserId();
        var rules = await _db.AlertRules
            .Where(r => r.UserId == userId || r.TargetUserId == userId)
            .ToListAsync(ct);

        return Ok(rules.Select(ToResponse).ToList());
    }

    [HttpGet("cluster/{clusterId:guid}")]
    public async Task<ActionResult<List<AlertRuleResponse>>> GetByCluster(Guid clusterId, CancellationToken ct)
    {
        var userId = GetUserId();
        var role = await GetClusterRoleAsync(clusterId, ct);

        IQueryable<AlertRule> query;

        if (role is ClusterRole.Owner or ClusterRole.Admin)
        {
            // Owner/Admin see all cluster rules
            query = _db.AlertRules.Where(r => r.ClusterId == clusterId);
        }
        else
        {
            // Manager/Viewer see only own rules or rules targeting self
            query = _db.AlertRules
                .Where(r => r.ClusterId == clusterId && (r.UserId == userId || r.TargetUserId == userId));
        }

        var rules = await query.ToListAsync(ct);
        return Ok(rules.Select(ToResponse).ToList());
    }

    [HttpPost]
    public async Task<ActionResult<AlertRuleResponse>> Create([FromBody] CreateAlertRuleRequest request, CancellationToken ct)
    {
        var userId = GetUserId();

        var role = await GetClusterRoleAsync(request.ClusterId, ct);
        if (role is null || role > ClusterRole.Manager) return Forbid();

        if (!Enum.TryParse<AlertComparator>(request.Comparator, true, out var comparator))
            return BadRequest(new { error = "Invalid comparator" });

        // RBAC for TargetUserId
        if (request.TargetUserId.HasValue)
        {
            if (role == ClusterRole.Manager)
            {
                // Manager can only create rules for self
                if (request.TargetUserId.Value != userId)
                    return Forbid();
            }
            else
            {
                // Owner/Admin: verify target is a cluster member
                var targetGrant = await _db.ClusterAccessGrants
                    .AnyAsync(g => g.ClusterId == request.ClusterId && g.UserId == request.TargetUserId.Value, ct);
                if (!targetGrant)
                    return BadRequest(new { error = "Target user is not a member of this cluster" });
            }
        }

        // Validate GroupId belongs to the same cluster
        if (request.GroupId.HasValue)
        {
            var groupExists = await _db.AlertRuleGroups.AnyAsync(
                g => g.Id == request.GroupId.Value && g.ClusterId == request.ClusterId, ct);
            if (!groupExists)
                return BadRequest(new { error = "Group does not exist in this cluster" });
        }

        var rule = new AlertRule
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            ClusterId = request.ClusterId,
            MetricKey = request.MetricKey,
            DimensionFilterJson = request.DimensionFilterJson,
            Comparator = comparator,
            WarnEnabled = request.WarnEnabled,
            WarnThreshold = request.WarnThreshold,
            CritEnabled = request.CritEnabled,
            CritThreshold = request.CritThreshold,
            CooldownSeconds = request.CooldownSeconds ?? 300,
            ChannelsJson = request.ChannelsJson,
            TargetUserId = request.TargetUserId,
            GroupId = request.GroupId,
            CreatedAt = DateTime.UtcNow
        };

        _db.AlertRules.Add(rule);
        await _db.SaveChangesAsync(ct);

        await _audit.AppendAsync(
            rule.ClusterId, ActorType.User, GetUserId().ToString(),
            AuditAction.RuleCreate, "AlertRule", rule.Id.ToString(),
            ct: ct);

        return CreatedAtAction(nameof(GetMyRules), null, ToResponse(rule));
    }

    [HttpPut("{id:guid}")]
    public async Task<ActionResult<AlertRuleResponse>> Update(Guid id, [FromBody] UpdateAlertRuleRequest request, CancellationToken ct)
    {
        var userId = GetUserId();
        var rule = await _db.AlertRules.FirstOrDefaultAsync(r => r.Id == id, ct);
        if (rule is null) return NotFound();

        var role = await GetClusterRoleAsync(rule.ClusterId, ct);

        // Owner/Admin can modify any rule in their cluster
        // Manager can only modify own rules
        if (role is ClusterRole.Owner or ClusterRole.Admin)
        {
            // allowed
        }
        else if (rule.UserId == userId)
        {
            // allowed - own rule
        }
        else
        {
            return NotFound();
        }

        if (request.MetricKey is not null) rule.MetricKey = request.MetricKey;
        if (request.DimensionFilterJson is not null) rule.DimensionFilterJson = request.DimensionFilterJson;
        if (request.Comparator is not null && Enum.TryParse<AlertComparator>(request.Comparator, true, out var comp))
            rule.Comparator = comp;
        if (request.WarnEnabled.HasValue) rule.WarnEnabled = request.WarnEnabled.Value;
        if (request.WarnThreshold.HasValue) rule.WarnThreshold = request.WarnThreshold;
        if (request.CritEnabled.HasValue) rule.CritEnabled = request.CritEnabled.Value;
        if (request.CritThreshold.HasValue) rule.CritThreshold = request.CritThreshold;
        if (request.CooldownSeconds.HasValue) rule.CooldownSeconds = request.CooldownSeconds.Value;
        if (request.ChannelsJson is not null) rule.ChannelsJson = request.ChannelsJson;
        if (request.GroupId.HasValue)
        {
            // Validate GroupId belongs to the same cluster
            if (request.GroupId.Value != Guid.Empty)
            {
                var groupExists = await _db.AlertRuleGroups.AnyAsync(
                    g => g.Id == request.GroupId.Value && g.ClusterId == rule.ClusterId, ct);
                if (!groupExists)
                    return BadRequest(new { error = "Group does not exist in this cluster" });
            }
            rule.GroupId = request.GroupId;
        }

        await _db.SaveChangesAsync(ct);

        await _audit.AppendAsync(
            rule.ClusterId, ActorType.User, GetUserId().ToString(),
            AuditAction.RuleUpdate, "AlertRule", rule.Id.ToString(),
            ct: ct);

        return Ok(ToResponse(rule));
    }

    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        var userId = GetUserId();
        var rule = await _db.AlertRules.FirstOrDefaultAsync(r => r.Id == id, ct);
        if (rule is null) return NotFound();

        var role = await GetClusterRoleAsync(rule.ClusterId, ct);

        // Owner/Admin can delete any rule in their cluster
        // Manager can only delete own rules
        if (role is ClusterRole.Owner or ClusterRole.Admin)
        {
            // allowed
        }
        else if (rule.UserId == userId)
        {
            // allowed - own rule
        }
        else
        {
            return NotFound();
        }

        _db.AlertRules.Remove(rule);
        await _db.SaveChangesAsync(ct);

        await _audit.AppendAsync(
            rule.ClusterId, ActorType.User, GetUserId().ToString(),
            AuditAction.RuleDelete, "AlertRule", id.ToString(),
            ct: ct);

        return NoContent();
    }
}
