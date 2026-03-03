using System.Net.WebSockets;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using StackExchange.Redis;
using Vezha.BusinessApi.Dtos;
using Vezha.Domain.Interfaces;

namespace Vezha.BusinessApi.Controllers;

[ApiController]
[Route("api/platform-admin")]
[Authorize]
public class AdminDashboardController : ControllerBase
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly IConnectionMultiplexer _redis;
    private readonly IActiveSessionTracker _sessionTracker;
    private readonly ILogger<AdminDashboardController> _logger;

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public AdminDashboardController(
        IServiceScopeFactory scopeFactory,
        IConnectionMultiplexer redis,
        IActiveSessionTracker sessionTracker,
        ILogger<AdminDashboardController> logger)
    {
        _scopeFactory = scopeFactory;
        _redis = redis;
        _sessionTracker = sessionTracker;
        _logger = logger;
    }

    [HttpGet("dashboard")]
    public async Task<IActionResult> Dashboard(CancellationToken ct)
    {
        if (!HttpContext.WebSockets.IsWebSocketRequest)
            return BadRequest(new { error = "WebSocket connection required" });

        if (User.FindFirstValue("is_platform_admin") != "true")
            return Forbid();

        var ws = await HttpContext.WebSockets.AcceptWebSocketAsync();

        try
        {
            await PushLoop(ws, ct);
        }
        catch (OperationCanceledException) { }
        catch (WebSocketException) { }
        finally
        {
            if (ws.State == WebSocketState.Open || ws.State == WebSocketState.CloseReceived)
            {
                try
                {
                    await ws.CloseAsync(
                        WebSocketCloseStatus.NormalClosure, "Done", CancellationToken.None);
                }
                catch { }
            }
        }

        return new EmptyResult();
    }

    private async Task PushLoop(WebSocket ws, CancellationToken ct)
    {
        var closeTask = DetectCloseAsync(ws, ct);

        while (ws.State == WebSocketState.Open && !ct.IsCancellationRequested)
        {
            var snapshot = await BuildSnapshotAsync(ct);
            var json = JsonSerializer.Serialize(snapshot, JsonOpts);
            var bytes = Encoding.UTF8.GetBytes(json);

            if (ws.State != WebSocketState.Open) break;

            await ws.SendAsync(
                bytes.AsMemory(), WebSocketMessageType.Text, true, ct);

            var delay = Task.Delay(3000, ct);
            var completed = await Task.WhenAny(delay, closeTask);
            if (completed == closeTask) break;
        }
    }

    private static async Task DetectCloseAsync(WebSocket ws, CancellationToken ct)
    {
        var buffer = new byte[128];
        while (!ct.IsCancellationRequested)
        {
            var result = await ws.ReceiveAsync(buffer, ct);
            if (result.MessageType == WebSocketMessageType.Close)
                return;
        }
    }

    private async Task<AdminDashboardSnapshot> BuildSnapshotAsync(CancellationToken ct)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<IBusinessDbContext>();

        var totalUsers = await db.Users.CountAsync(ct);
        var totalCustomers = await db.Customers.CountAsync(ct);
        var totalClusters = await db.Clusters.CountAsync(ct);
        var totalServers = await db.Servers.CountAsync(ct);

        var serversByLicense = await BuildServersByLicenseAsync(db, ct);
        var onlineServers = await CountOnlineServersAsync();
        var terminalSessions = await _sessionTracker.GetActiveCountAsync("terminal", ct);
        var vncSessions = await _sessionTracker.GetActiveCountAsync("vnc", ct);

        return new AdminDashboardSnapshot(
            totalUsers, totalCustomers, totalClusters, totalServers,
            onlineServers, serversByLicense,
            terminalSessions, vncSessions);
    }

    private static async Task<Dictionary<string, int>> BuildServersByLicenseAsync(
        IBusinessDbContext db, CancellationToken ct)
    {
        var servers = await db.Servers
            .Include(s => s.Cluster)
            .ThenInclude(c => c.Owner)
            .ThenInclude(u => u.Customer)
            .ToListAsync(ct);

        return servers
            .GroupBy(s => s.Cluster.Owner.Customer.EffectiveLicenseLevel.ToString())
            .ToDictionary(g => g.Key, g => g.Count());
    }

    private async Task<long> CountOnlineServersAsync()
    {
        var server = _redis.GetServers().FirstOrDefault();
        if (server is null) return 0;

        long count = 0;
        await foreach (var _ in server.KeysAsync(pattern: "sess:owner:*"))
            count++;
        return count;
    }
}
