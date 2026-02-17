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
    private readonly ILogger<LiveTelemetryController> _logger;

    public LiveTelemetryController(ILiveViewPublisher liveViewPublisher, IBusinessDbContext db, ILogger<LiveTelemetryController> logger)
    {
        _liveViewPublisher = liveViewPublisher;
        _db = db;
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
    public async Task StreamTelemetry(Guid serverId, CancellationToken ct)
    {
        var server = await _db.Servers.FindAsync(new object[] { serverId }, ct);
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

        Response.Headers.ContentType = "text/event-stream";
        Response.Headers.CacheControl = "no-cache";
        Response.Headers.Connection = "keep-alive";

        _logger.LogInformation("SSE client connected for server {ServerId}", serverId);

        try
        {
            await foreach (var sampleBytes in _liveViewPublisher.SubscribeAsync(serverId, ct))
            {
                var sample = TelemetrySample.Parser.ParseFrom(sampleBytes);

                var payload = new
                {
                    seq = sample.Seq,
                    timestamp = sample.Timestamp?.ToDateTime().ToString("O"),
                    metrics = sample.Metrics.Select(m => new
                    {
                        key = m.MetricKey,
                        labels = m.Labels.Count > 0
                            ? m.Labels.ToDictionary(kv => kv.Key, kv => kv.Value)
                            : null,
                        value = m.Value
                    })
                };

                var json = JsonSerializer.Serialize(payload, JsonOpts);
                await Response.WriteAsync($"data: {json}\n\n", ct);
                await Response.Body.FlushAsync(ct);
            }
        }
        catch (OperationCanceledException)
        {
            // Client disconnected
        }

        _logger.LogInformation("SSE client disconnected for server {ServerId}", serverId);
    }

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };
}
