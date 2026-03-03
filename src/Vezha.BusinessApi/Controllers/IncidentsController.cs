using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Vezha.BusinessApi.Dtos;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;

namespace Vezha.BusinessApi.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize]
public class IncidentsController : ControllerBase
{
    private readonly IBusinessDbContext _db;

    public IncidentsController(IBusinessDbContext db)
    {
        _db = db;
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

    [HttpGet("cluster/{clusterId:guid}")]
    public async Task<ActionResult<List<IncidentResponse>>> GetByCluster(Guid clusterId, CancellationToken ct)
    {
        var role = await GetClusterRoleAsync(clusterId, ct);
        if (role is null && !IsPlatformAdmin()) return Forbid();

        var incidents = await _db.Incidents
            .Where(i => i.ClusterId == clusterId)
            .OrderByDescending(i => i.StartedAt)
            .Select(i => new IncidentResponse(i.Id, i.ClusterId, i.ServerId, i.Type.ToString(),
                i.Severity.ToString(), i.IsGlobal, i.StartedAt, i.EndedAt, i.MetadataJson))
            .ToListAsync(ct);

        return Ok(incidents);
    }

    [HttpGet("{id:guid}")]
    public async Task<ActionResult<IncidentResponse>> GetById(Guid id, CancellationToken ct)
    {
        var i = await _db.Incidents.FindAsync(new object[] { id }, ct);
        if (i is null) return NotFound();

        var role = await GetClusterRoleAsync(i.ClusterId, ct);
        if (role is null && !IsPlatformAdmin()) return Forbid();

        return Ok(new IncidentResponse(i.Id, i.ClusterId, i.ServerId, i.Type.ToString(),
            i.Severity.ToString(), i.IsGlobal, i.StartedAt, i.EndedAt, i.MetadataJson));
    }

    [HttpGet("{id:guid}/events")]
    public async Task<ActionResult<List<IncidentEventResponse>>> GetEvents(Guid id, CancellationToken ct)
    {
        var incident = await _db.Incidents.FindAsync(new object[] { id }, ct);
        if (incident is null) return NotFound();

        var role = await GetClusterRoleAsync(incident.ClusterId, ct);
        if (role is null && !IsPlatformAdmin()) return Forbid();

        var events = await _db.IncidentEvents
            .Where(e => e.IncidentId == id)
            .OrderBy(e => e.CreatedAt)
            .Select(e => new IncidentEventResponse(e.Id, e.EventType, e.Message, e.CreatedAt))
            .ToListAsync(ct);

        return Ok(events);
    }
}
