using System.Security.Claims;
using System.Text;
using System.Globalization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;

namespace Vezha.BusinessApi.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize]
public class PrometheusController : ControllerBase
{
    private readonly IBusinessDbContext _db;
    private readonly IMetricsReader _metricsReader;

    public PrometheusController(IBusinessDbContext db, IMetricsReader metricsReader)
    {
        _db = db;
        _metricsReader = metricsReader;
    }

    private Guid GetUserId() => Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
    private bool IsPlatformAdmin() => User.FindFirstValue("is_platform_admin") == "true";

    [HttpGet("user/{userId:guid}")]
    [Produces("text/plain")]
    public async Task<IActionResult> GetUserMetrics(
        Guid userId, [FromQuery] int minutes = 5, CancellationToken ct = default)
    {
        if (userId != GetUserId() && !IsPlatformAdmin()) return Forbid();
        if (minutes < 1) minutes = 1;
        if (minutes > 60) minutes = 60;

        var since = DateTime.UtcNow.AddMinutes(-minutes);

        var user = await _db.Users.Include(u => u.Customer)
            .FirstOrDefaultAsync(u => u.Id == userId, ct);
        if (user is null) return NotFound();

        var servers = await _db.Servers
            .Where(s => s.Cluster.OwnerId == userId)
            .Select(s => new { s.Id, s.Name, s.Hostname, ClusterName = s.Cluster.Name })
            .ToListAsync(ct);

        if (servers.Count == 0)
            return Content("# No servers found for this user\n", "text/plain");

        var sb = new StringBuilder();

        // Server info metric (always available)
        sb.AppendLine("# HELP vezha_server_info Server metadata");
        sb.AppendLine("# TYPE vezha_server_info gauge");
        foreach (var server in servers)
        {
            var name = EscapeLabel(server.Name ?? "");
            var hostname = EscapeLabel(server.Hostname ?? "");
            var cluster = EscapeLabel(server.ClusterName);
            sb.AppendLine($"vezha_server_info{{server_id=\"{server.Id}\",name=\"{name}\",hostname=\"{hostname}\",cluster=\"{cluster}\"}} 1");
        }

        sb.AppendLine();
        sb.AppendLine("# HELP vezha_user_servers_total Total number of servers for the user");
        sb.AppendLine("# TYPE vezha_user_servers_total gauge");
        sb.AppendLine($"vezha_user_servers_total{{user_id=\"{userId}\"}} {servers.Count}");

        // Host metrics (plan 360+)
        var serverIds = servers.Select(s => s.Id).ToList();
        var hostMetrics = await _metricsReader.GetLatestHostMetricsAsync(serverIds, since, ct);

        if (hostMetrics.Count > 0)
        {
            var grouped = hostMetrics.GroupBy(m => m.MetricKey);
            foreach (var group in grouped)
            {
                var metricName = SanitizeMetricName(group.Key);
                sb.AppendLine();
                sb.AppendLine($"# HELP vezha_host_{metricName} Host metric {group.Key}");
                sb.AppendLine($"# TYPE vezha_host_{metricName} gauge");
                foreach (var m in group)
                {
                    var serverName = EscapeLabel(servers.First(s => s.Id == m.ServerId).Name ?? "");
                    sb.AppendLine($"vezha_host_{metricName}{{server_id=\"{m.ServerId}\",server_name=\"{serverName}\"}} {FormatMetricValue(m.Value)}");
                }
            }
        }

        // Process metrics (plan 720+, license is on the customer/tenant)
        if (user.Customer is not null
            && user.Customer.EffectiveLicenseLevel >= LicenseLevel.Level720)
        {
            var processMetrics = await _metricsReader.GetLatestProcessMetricsAsync(serverIds, since, ct);

            if (processMetrics.Count > 0)
            {
                var grouped = processMetrics.GroupBy(m => m.MetricKey);
                foreach (var group in grouped)
                {
                    var metricName = SanitizeMetricName(group.Key);
                    sb.AppendLine();
                    sb.AppendLine($"# HELP vezha_process_{metricName} Process metric {group.Key}");
                    sb.AppendLine($"# TYPE vezha_process_{metricName} gauge");
                    foreach (var m in group)
                    {
                        var serverName = EscapeLabel(servers.First(s => s.Id == m.ServerId).Name ?? "");
                        sb.AppendLine($"vezha_process_{metricName}{{server_id=\"{m.ServerId}\",server_name=\"{serverName}\",group_kind=\"{EscapeLabel(m.GroupKind)}\",group_id=\"{EscapeLabel(m.GroupId)}\"}} {FormatMetricValue(m.Value)}");
                    }
                }
            }
        }

        return Content(sb.ToString(), "text/plain; version=0.0.4; charset=utf-8");
    }

    private static string EscapeLabel(string value)
    {
        return value
            .Replace("\\", "\\\\")
            .Replace("\"", "\\\"")
            .Replace("\n", "\\n");
    }

    private static string SanitizeMetricName(string name)
    {
        return name.Replace('.', '_').Replace('-', '_').Replace('/', '_').ToLowerInvariant();
    }

    private static string FormatMetricValue(double value)
    {
        return value.ToString("G17", CultureInfo.InvariantCulture);
    }
}
