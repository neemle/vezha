using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Vezha.Domain.Interfaces;

namespace Vezha.BusinessApi.Controllers;

[ApiController]
[Route("api/servers")]
[Authorize]
public class HistoricalMetricsController : ControllerBase
{
    private readonly IBusinessDbContext _db;
    private readonly IMetricsReader _metricsReader;

    public HistoricalMetricsController(IBusinessDbContext db, IMetricsReader metricsReader)
    {
        _db = db;
        _metricsReader = metricsReader;
    }

    private Guid GetUserId() =>
        Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);

    private bool IsPlatformAdmin() =>
        User.FindFirstValue("is_platform_admin") == "true";

    [HttpGet("{serverId:guid}/historical-metrics")]
    public async Task<IActionResult> GetHistoricalMetrics(
        Guid serverId,
        [FromQuery] DateTime? from,
        [FromQuery] DateTime? to,
        [FromQuery] int intervalMinutes = 5,
        CancellationToken ct = default)
    {
        if (from is null || to is null)
            return BadRequest(new { error = "Both 'from' and 'to' are required" });

        var span = to.Value - from.Value;
        if (span > TimeSpan.FromDays(7))
            return BadRequest(new { error = "Date range must not exceed 7 days" });

        if (from.Value < DateTime.UtcNow.AddDays(-30))
            return BadRequest(new { error = "From date must be within last 30 days" });

        intervalMinutes = Math.Clamp(intervalMinutes, 1, 60);
        var interval = TimeSpan.FromMinutes(intervalMinutes);

        var server = await _db.Servers
            .Include(s => s.Cluster).ThenInclude(c => c.Owner)
                .ThenInclude(u => u.Customer)
            .FirstOrDefaultAsync(s => s.Id == serverId, ct);

        if (server is null) return NotFound();

        if (!IsPlatformAdmin())
        {
            var userId = GetUserId();
            var grant = await _db.ClusterAccessGrants
                .FirstOrDefaultAsync(
                    g => g.ClusterId == server.ClusterId && g.UserId == userId, ct);
            if (grant is null) return Forbid();
        }

        var level = await GetEffectiveLicenseLevelAsync(serverId, server, ct);

        var hostMetrics = await _metricsReader.GetHistoricalHostMetricsAsync(
            serverId, from.Value, to.Value, interval, ct);

        object? processMetrics = null;
        if (level >= Domain.Enums.LicenseLevel.Level720)
        {
            processMetrics = await _metricsReader.GetHistoricalProcessMetricsAsync(
                serverId, from.Value, to.Value, interval, ct);
        }

        return Ok(new
        {
            from = from.Value,
            to = to.Value,
            intervalMinutes,
            hostMetrics = hostMetrics.Select(m => new
            {
                bucket = m.Bucket,
                metricKey = m.MetricKey,
                value = m.Value
            }),
            processMetrics = processMetrics is null
                ? null
                : ((IEnumerable<HistoricalProcessMetric>)processMetrics)
                    .Select(m => new
                    {
                        bucket = m.Bucket,
                        groupKind = m.GroupKind,
                        groupId = m.GroupId,
                        metricKey = m.MetricKey,
                        value = m.Value
                    })
        });
    }

    private async Task<Domain.Enums.LicenseLevel> GetEffectiveLicenseLevelAsync(
        Guid serverId, Domain.Entities.Server server, CancellationToken ct)
    {
        var assignment = await _db.ServerLicenseAssignments
            .Include(a => a.License)
            .FirstOrDefaultAsync(a =>
                a.ServerId == serverId
                && !a.IsPending
                && a.DeactivatedAt == null
                && a.License.PausedAt == null, ct);

        if (assignment is not null && assignment.License.IsActive)
            return assignment.License.Level;

        return server.Cluster?.Owner?.Customer?.EffectiveLicenseLevel
            ?? Domain.Enums.LicenseLevel.Level360;
    }
}
