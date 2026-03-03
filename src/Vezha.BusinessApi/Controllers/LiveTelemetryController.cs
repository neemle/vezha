using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Vezha.Domain.Interfaces;
using Vezha.Proto.V1;

using ClusterRole = Vezha.Domain.Enums.ClusterRole;

namespace Vezha.BusinessApi.Controllers;

[ApiController]
[Route("api/servers")]
[Authorize]
public class LiveTelemetryController : ControllerBase
{
    private readonly ILiveViewPublisher _liveViewPublisher;
    private readonly IBusinessDbContext _db;
    private readonly IMetricsReader _metricsReader;
    private readonly ILogger<LiveTelemetryController> _logger;

    public LiveTelemetryController(
        ILiveViewPublisher liveViewPublisher, IBusinessDbContext db,
        IMetricsReader metricsReader, ILogger<LiveTelemetryController> logger)
    {
        _liveViewPublisher = liveViewPublisher;
        _db = db;
        _metricsReader = metricsReader;
        _logger = logger;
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

    [HttpGet("{serverId:guid}/live-telemetry")]
    public async Task StreamTelemetry(
        Guid serverId,
        [FromQuery] bool includeProcesses = false,
        [FromQuery] bool includeServices = false,
        [FromQuery] bool includeContainers = false,
        CancellationToken ct = default)
    {
        var server = await _db.Servers
            .Include(s => s.Cluster).ThenInclude(c => c.Owner).ThenInclude(u => u.Customer)
            .FirstOrDefaultAsync(s => s.Id == serverId, ct);
        if (server is null)
        {
            Response.StatusCode = 404;
            return;
        }

        var role = await GetClusterRoleAsync(server.ClusterId, ct);
        if (role is null && !IsPlatformAdmin())
        {
            Response.StatusCode = 403;
            return;
        }

        if (includeProcesses || includeServices || includeContainers)
        {
            var level = await GetEffectiveLicenseLevelAsync(serverId, server, ct);
            if (includeContainers && level < Domain.Enums.LicenseLevel.Total)
            {
                Response.StatusCode = 403;
                await Response.WriteAsJsonAsync(
                    new { error = "Total license required for containers" }, ct);
                return;
            }
            if ((includeProcesses || includeServices) && level < Domain.Enums.LicenseLevel.Level720)
            {
                Response.StatusCode = 403;
                await Response.WriteAsJsonAsync(
                    new { error = "License level 720+ required" }, ct);
                return;
            }
        }

        Response.Headers.ContentType = "text/event-stream";
        Response.Headers.CacheControl = "no-cache";
        Response.Headers.Connection = "keep-alive";

        _logger.LogInformation(
            "SSE client connected for server {ServerId} (processes={IncludeProcesses}, services={IncludeServices}, containers={IncludeContainers})",
            serverId, includeProcesses, includeServices, includeContainers);

        var dbMetrics = await FetchDbMetricsAsync(serverId, ct);

        var latest = await _liveViewPublisher.GetLatestSampleAsync(serverId, ct);
        if (latest is not null)
        {
            await WriteSampleAsync(latest, includeProcesses, includeServices, includeContainers, dbMetrics, ct);
        }

        try
        {
            await foreach (var sampleBytes in _liveViewPublisher.SubscribeAsync(serverId, ct))
            {
                await WriteSampleAsync(sampleBytes, includeProcesses, includeServices, includeContainers, dbMetrics, ct);
            }
        }
        catch (OperationCanceledException)
        {
            // Client disconnected
        }

        _logger.LogInformation("SSE client disconnected for server {ServerId}", serverId);
    }

    private async Task WriteSampleAsync(
        byte[] sampleBytes, bool includeProcesses, bool includeServices,
        bool includeContainers, List<object> dbMetrics, CancellationToken ct)
    {
        var sample = TelemetrySample.Parser.ParseFrom(sampleBytes);
        var agentMetrics = sample.Metrics.Select(m => new
        {
            key = m.MetricKey,
            labels = m.Labels.Count > 0
                ? m.Labels.ToDictionary(kv => kv.Key, kv => kv.Value)
                : null,
            value = m.Value
        });
        var metrics = agentMetrics.Concat(dbMetrics.Cast<object>());

        var dict = new Dictionary<string, object?>
        {
            ["seq"] = sample.Seq,
            ["timestamp"] = sample.Timestamp?.ToDateTime().ToString("O"),
            ["metrics"] = metrics
        };

        if (includeProcesses) dict["processEntries"] = MapProcessEntries(sample);
        if (includeServices) dict["services"] = MapServices(sample);
        if (includeContainers) dict["containers"] = MapContainers(sample);

        var json = JsonSerializer.Serialize(dict, JsonOpts);
        await Response.WriteAsync($"data: {json}\n\n", ct);
        await Response.Body.FlushAsync(ct);
    }

    private static object[] MapProcessEntries(TelemetrySample sample)
    {
        return sample.ProcessEntries.Select(p => new
        {
            pid = p.Pid,
            ppid = p.Ppid,
            name = p.Name,
            exe = p.Exe,
            cmdline = p.Cmdline,
            status = p.Status,
            user = p.User,
            cpuPct = p.CpuPct,
            rssMib = p.RssMib,
            virtMib = p.VirtMib,
            readBytesPerSec = p.ReadBytesSec,
            writeBytesPerSec = p.WriteBytesSec,
            startTime = p.StartTime
        }).ToArray();
    }

    private static object[] MapServices(TelemetrySample sample)
    {
        return sample.Services.Select(s => new
        {
            name = s.Name,
            displayName = s.DisplayName,
            status = s.Status,
            enabled = s.Enabled,
            description = s.Description,
            isAgent = s.IsAgent
        }).ToArray();
    }

    private static object[] MapContainers(TelemetrySample sample)
    {
        return sample.Containers.Select(c => new
        {
            containerId = c.ContainerId,
            name = c.Name,
            image = c.Image,
            state = c.State.ToString().Replace("ContainerState", "").ToLowerInvariant(),
            status = c.Status,
            created = c.Created,
            stackName = c.StackName,
            serviceName = c.ServiceName,
            ports = c.Ports.Select(p => new
            {
                privatePort = p.PrivatePort,
                publicPort = p.PublicPort,
                protocol = p.Protocol,
                ip = p.Ip
            }).ToArray(),
            cpuPct = c.CpuPct,
            memoryMib = c.MemoryMib,
            memoryLimitMib = c.MemoryLimitMib,
            healthStatus = c.HealthStatus,
            readKibS = c.ReadKibS,
            writeKibS = c.WriteKibS
        }).ToArray();
    }

    private async Task<List<object>> FetchDbMetricsAsync(Guid serverId, CancellationToken ct)
    {
        var result = new List<object>();
        var since = DateTime.UtcNow.AddDays(-1);
        var hostMetrics = await _metricsReader.GetLatestHostMetricsAsync(
            new[] { serverId }, since, ct);

        foreach (var m in hostMetrics)
        {
            if (m.MetricKey == "license.days_until_expiry")
            {
                result.Add(new
                {
                    key = m.MetricKey,
                    labels = (Dictionary<string, string>?)null,
                    value = m.Value
                });
            }
        }
        return result;
    }

    private async Task<Domain.Enums.LicenseLevel> GetEffectiveLicenseLevelAsync(
        Guid serverId, Domain.Entities.Server server, CancellationToken ct)
    {
        try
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
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex,
                "Failed to query license assignments for server {ServerId}, falling back to customer level",
                serverId);
        }

        return server.Cluster?.Owner?.Customer?.EffectiveLicenseLevel
            ?? Domain.Enums.LicenseLevel.Level360;
    }

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };
}
