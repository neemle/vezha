using System.Net.WebSockets;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Google.Protobuf;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Vezha.Proto.V1;

namespace Vezha.BusinessApi.Controllers;

[ApiController]
[Route("api/servers")]
[Authorize]
public class VncController : ControllerBase
{
    private readonly IBusinessDbContext _db;
    private readonly IRemoteSessionPublisher _remoteSession;
    private readonly ICommandPublisher _commandPublisher;
    private readonly IAuditService _audit;
    private readonly ILogger<VncController> _logger;

    public VncController(
        IBusinessDbContext db,
        IRemoteSessionPublisher remoteSession,
        ICommandPublisher commandPublisher,
        IAuditService audit,
        ILogger<VncController> logger)
    {
        _db = db;
        _remoteSession = remoteSession;
        _commandPublisher = commandPublisher;
        _audit = audit;
        _logger = logger;
    }

    [HttpGet("{serverId:guid}/vnc")]
    public async Task<IActionResult> Vnc(Guid serverId, [FromQuery] int quality = 50, [FromQuery] int fps = 10, CancellationToken ct = default)
    {
        if (!HttpContext.WebSockets.IsWebSocketRequest)
            return BadRequest(new { error = "WebSocket connection required" });

        var userId = Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        var isPlatformAdmin = User.FindFirstValue("is_platform_admin") == "true";

        var server = await _db.Servers
            .Include(s => s.Cluster).ThenInclude(c => c.Owner)
            .FirstOrDefaultAsync(s => s.Id == serverId, ct);
        if (server is null) return NotFound();

        // RBAC: Admin+ or platform admin or cluster owner
        if (!isPlatformAdmin && server.Cluster.OwnerId != userId)
        {
            var grant = await _db.ClusterAccessGrants
                .FirstOrDefaultAsync(g => g.ClusterId == server.ClusterId && g.UserId == userId, ct);
            if (grant is null || grant.Role > Domain.Enums.ClusterRole.Admin)
                return Forbid();
        }

        // License check: >= 720
        var ownerLicense = server.Cluster.Owner.LicenseLevel;
        if (ownerLicense < Domain.Enums.LicenseLevel.Level720)
            return StatusCode(403, new { error = "License level 720+ required for VNC access" });

        var ws = await HttpContext.WebSockets.AcceptWebSocketAsync();
        var sessionId = Guid.NewGuid().ToString();
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();

        await _audit.AppendAsync(server.ClusterId, ActorType.User, userId.ToString(),
            AuditAction.VncSessionStarted, "Server", serverId.ToString(),
            JsonSerializer.Serialize(new { sessionId, quality, fps }), ip, ct);

        // Send VNC start command to agent
        var startCmd = new ServerToAgent
        {
            Command = new Command
            {
                CommandId = sessionId,
                CommandType = CommandType.VncStart,
                Params =
                {
                    { "session_id", sessionId },
                    { "quality", quality.ToString() },
                    { "fps", fps.ToString() }
                }
            }
        };
        await _commandPublisher.PublishCommandAsync(serverId, startCmd.ToByteArray(), ct);

        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);

            // Task A: agent → client (subscribe to Redis, send JPEG frames to WebSocket)
            var agentToClient = Task.Run(async () =>
            {
                try
                {
                    await foreach (var data in _remoteSession.SubscribeToClientAsync(serverId, sessionId, "vnc", cts.Token))
                    {
                        var vncData = VncData.Parser.ParseFrom(data);
                        if (vncData.Action == Proto.V1.VncAction.Frame && vncData.Data.Length > 0 && ws.State == WebSocketState.Open)
                        {
                            await ws.SendAsync(vncData.Data.Memory, WebSocketMessageType.Binary, true, cts.Token);
                        }
                        else if (vncData.Action == Proto.V1.VncAction.Stopped || vncData.Action == Proto.V1.VncAction.Error)
                        {
                            cts.Cancel();
                            break;
                        }
                    }
                }
                catch (OperationCanceledException) { }
            }, cts.Token);

            // Task B: client → agent (receive input events from WebSocket, publish to Redis)
            var clientToAgent = Task.Run(async () =>
            {
                var buffer = new byte[4096];
                try
                {
                    while (ws.State == WebSocketState.Open && !cts.Token.IsCancellationRequested)
                    {
                        var result = await ws.ReceiveAsync(buffer, cts.Token);
                        if (result.MessageType == WebSocketMessageType.Close)
                        {
                            cts.Cancel();
                            break;
                        }

                        var received = buffer.AsMemory(0, result.Count);
                        var vncInput = new VncData
                        {
                            SessionId = sessionId,
                            Data = ByteString.CopyFrom(received.Span),
                            Action = Proto.V1.VncAction.Input
                        };

                        var wrappedMsg = new ServerToAgent { VncData = vncInput };
                        await _commandPublisher.PublishCommandAsync(serverId, wrappedMsg.ToByteArray(), cts.Token);
                    }
                }
                catch (OperationCanceledException) { }
                catch (WebSocketException) { }
            }, cts.Token);

            await Task.WhenAny(agentToClient, clientToAgent);
            cts.Cancel();

            try { await Task.WhenAll(agentToClient, clientToAgent); } catch { }
        }
        finally
        {
            // Send VNC stop command
            var stopCmd = new ServerToAgent
            {
                Command = new Command
                {
                    CommandId = Guid.NewGuid().ToString(),
                    CommandType = CommandType.VncStop,
                    Params = { { "session_id", sessionId } }
                }
            };
            await _commandPublisher.PublishCommandAsync(serverId, stopCmd.ToByteArray());

            await _audit.AppendAsync(server.ClusterId, ActorType.User, userId.ToString(),
                AuditAction.VncSessionEnded, "Server", serverId.ToString(),
                JsonSerializer.Serialize(new { sessionId }), ip);

            if (ws.State == WebSocketState.Open || ws.State == WebSocketState.CloseReceived)
            {
                try { await ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "Session ended", CancellationToken.None); } catch { }
            }
        }

        return new EmptyResult();
    }
}
