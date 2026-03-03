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
[Route("api/process-favorites")]
[Authorize]
public class ProcessFavoritesController : ControllerBase
{
    private readonly IBusinessDbContext _db;
    private readonly IAuditService _audit;

    public ProcessFavoritesController(
        IBusinessDbContext db, IAuditService audit)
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

    private async Task<LicenseLevel> GetClusterLicenseLevelAsync(
        Guid clusterId, CancellationToken ct)
    {
        var cluster = await _db.Clusters
            .Include(c => c.Owner)
            .ThenInclude(u => u.Customer)
            .FirstOrDefaultAsync(c => c.Id == clusterId, ct);
        return cluster?.Owner?.Customer?.EffectiveLicenseLevel
            ?? LicenseLevel.Level360;
    }

    private static ProcessFavoriteResponse ToResponse(ProcessFavorite f) =>
        new(f.Id, f.UserId, f.ClusterId, f.CmdlinePattern,
            f.DisplayName, f.CreatedAt);

    [HttpGet("cluster/{clusterId:guid}")]
    public async Task<ActionResult<List<ProcessFavoriteResponse>>>
        GetByCluster(Guid clusterId, CancellationToken ct)
    {
        var role = await GetClusterRoleAsync(clusterId, ct);
        if (role is null) return Forbid();

        var level = await GetClusterLicenseLevelAsync(clusterId, ct);
        if (level < LicenseLevel.Level720)
            return StatusCode(403, new { error = "License 720+ required" });

        var favorites = await _db.ProcessFavorites
            .Where(f => f.ClusterId == clusterId)
            .ToListAsync(ct);

        return Ok(favorites.Select(ToResponse).ToList());
    }

    [HttpPost]
    public async Task<ActionResult<ProcessFavoriteResponse>> Create(
        [FromBody] CreateProcessFavoriteRequest request,
        CancellationToken ct)
    {
        var userId = GetUserId();
        var role = await GetClusterRoleAsync(request.ClusterId, ct);
        if (role is null || role > ClusterRole.Manager)
            return Forbid();

        var level = await GetClusterLicenseLevelAsync(
            request.ClusterId, ct);
        if (level < LicenseLevel.Level720)
            return StatusCode(403, new { error = "License 720+ required" });

        // Check for duplicate pattern in cluster
        var exists = await _db.ProcessFavorites.AnyAsync(
            f => f.ClusterId == request.ClusterId
                && f.CmdlinePattern == request.CmdlinePattern, ct);
        if (exists)
            return Conflict(new { error = "Pattern already favorited" });

        var favorite = new ProcessFavorite
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            ClusterId = request.ClusterId,
            CmdlinePattern = request.CmdlinePattern,
            DisplayName = request.DisplayName,
            CreatedAt = DateTime.UtcNow
        };

        _db.ProcessFavorites.Add(favorite);
        await _db.SaveChangesAsync(ct);

        await _audit.AppendAsync(
            favorite.ClusterId, ActorType.User, userId.ToString(),
            AuditAction.ProcessFavoriteCreate, "ProcessFavorite",
            favorite.Id.ToString(), ct: ct);

        return Created($"/api/process-favorites/{favorite.Id}",
            ToResponse(favorite));
    }

    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(
        Guid id, CancellationToken ct)
    {
        var userId = GetUserId();
        var favorite = await _db.ProcessFavorites
            .FirstOrDefaultAsync(f => f.Id == id, ct);
        if (favorite is null) return NotFound();

        var role = await GetClusterRoleAsync(favorite.ClusterId, ct);
        if (role is ClusterRole.Owner or ClusterRole.Admin) { }
        else if (favorite.UserId == userId) { }
        else return NotFound();

        _db.ProcessFavorites.Remove(favorite);
        await _db.SaveChangesAsync(ct);

        await _audit.AppendAsync(
            favorite.ClusterId, ActorType.User, userId.ToString(),
            AuditAction.ProcessFavoriteDelete, "ProcessFavorite",
            id.ToString(), ct: ct);

        return NoContent();
    }
}
