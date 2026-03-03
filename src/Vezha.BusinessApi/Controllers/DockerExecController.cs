using System.Net.WebSockets;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Google.Protobuf;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Vezha.Domain.Interfaces;
using Vezha.Proto.V1;

using ActorType = Vezha.Domain.Enums.ActorType;
using AuditAction = Vezha.Domain.Enums.AuditAction;
using ClusterRole = Vezha.Domain.Enums.ClusterRole;
using LicenseLevel = Vezha.Domain.Enums.LicenseLevel;

namespace Vezha.BusinessApi.Controllers;

[ApiController]
[Route("api/servers")]
[Authorize]
public partial class DockerExecController : ControllerBase
{
    private readonly IBusinessDbContext _db;
    private readonly IRemoteSessionPublisher _remoteSession;
    private readonly ICommandPublisher _commandPublisher;
    private readonly IAuditService _audit;
    private readonly IActiveSessionTracker _sessionTracker;
    private readonly ILogger<DockerExecController> _logger;

    public DockerExecController(
        IBusinessDbContext db,
        IRemoteSessionPublisher remoteSession,
        ICommandPublisher commandPublisher,
        IAuditService audit,
        IActiveSessionTracker sessionTracker,
        ILogger<DockerExecController> logger)
    {
        _db = db;
        _remoteSession = remoteSession;
        _commandPublisher = commandPublisher;
        _audit = audit;
        _sessionTracker = sessionTracker;
        _logger = logger;
    }

    [HttpGet("{serverId:guid}/docker/containers/{containerId}/exec")]
    public async Task<IActionResult> DockerExec(
        Guid serverId, string containerId, CancellationToken ct)
    {
        if (!HttpContext.WebSockets.IsWebSocketRequest)
            return BadRequest(new { error = "WebSocket connection required" });

        if (!IsValidContainerId(containerId))
            return BadRequest(new { error = "Invalid container ID format" });

        var userId = Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        var isPlatformAdmin = User.FindFirstValue("is_platform_admin") == "true";

        var server = await _db.Servers
            .Include(s => s.Cluster).ThenInclude(c => c.Owner).ThenInclude(u => u.Customer)
            .FirstOrDefaultAsync(s => s.Id == serverId, ct);
        if (server is null) return NotFound();

        if (!isPlatformAdmin && server.Cluster.OwnerId != userId)
        {
            var grant = await _db.ClusterAccessGrants
                .FirstOrDefaultAsync(g => g.ClusterId == server.ClusterId && g.UserId == userId, ct);
            if (grant is null || grant.Role > ClusterRole.Admin)
                return Forbid();
        }

        var effectiveLevel = await GetEffectiveLicenseLevelAsync(serverId, server, ct);
        if (effectiveLevel < LicenseLevel.Total)
            return StatusCode(403, new { error = "Total license required for Docker exec" });

        var ws = await HttpContext.WebSockets.AcceptWebSocketAsync();
        var sessionId = Guid.NewGuid().ToString();
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();

        await _sessionTracker.TrackStartAsync("terminal", sessionId, ct);

        await _audit.AppendAsync(server.ClusterId, ActorType.User, userId.ToString(),
            AuditAction.DockerExecSessionStarted, "Server", serverId.ToString(),
            JsonSerializer.Serialize(new { sessionId, containerId }), ip, ct);

        var startCmd = new ServerToAgent
        {
            Command = new Command
            {
                CommandId = sessionId,
                CommandType = CommandType.DockerExecStart,
                Params =
                {
                    { "session_id", sessionId },
                    { "container_id", containerId }
                }
            }
        };
        await _commandPublisher.PublishCommandAsync(serverId, startCmd.ToByteArray(), ct);

        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);

            var agentToClient = Task.Run(async () =>
            {
                try
                {
                    await foreach (var data in _remoteSession.SubscribeToClientAsync(
                        serverId, sessionId, "terminal", cts.Token))
                    {
                        var termData = TerminalData.Parser.ParseFrom(data);
                        if (termData.Action == TerminalAction.Data
                            || termData.Action == TerminalAction.Started
                            || termData.Action == TerminalAction.Exited)
                        {
                            if (termData.Data.Length > 0 && ws.State == WebSocketState.Open)
                            {
                                await ws.SendAsync(
                                    termData.Data.Memory, WebSocketMessageType.Binary,
                                    true, cts.Token);
                            }
                            if (termData.Action == TerminalAction.Exited)
                            {
                                cts.Cancel();
                                break;
                            }
                        }
                    }
                }
                catch (OperationCanceledException) { }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Docker exec agentToClient failed for {SessionId}", sessionId);
                }
            }, cts.Token);

            var clientToAgent = Task.Run(async () =>
            {
                var buffer = new byte[8192];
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
                        var text = Encoding.UTF8.GetString(received.Span);

                        TerminalData termMsg;
                        if (text.TrimStart().StartsWith("{") && text.Contains("resize"))
                        {
                            termMsg = new TerminalData
                            {
                                SessionId = sessionId,
                                Data = ByteString.CopyFrom(received.Span),
                                Action = TerminalAction.Resize
                            };
                        }
                        else
                        {
                            termMsg = new TerminalData
                            {
                                SessionId = sessionId,
                                Data = ByteString.CopyFrom(received.Span),
                                Action = TerminalAction.Data
                            };
                        }

                        var wrappedMsg = new ServerToAgent { TerminalData = termMsg };
                        await _commandPublisher.PublishCommandAsync(
                            serverId, wrappedMsg.ToByteArray(), cts.Token);
                    }
                }
                catch (OperationCanceledException) { }
                catch (WebSocketException) { }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Docker exec clientToAgent failed for {SessionId}", sessionId);
                }
            }, cts.Token);

            await Task.WhenAny(agentToClient, clientToAgent);
            cts.Cancel();

            try { await Task.WhenAll(agentToClient, clientToAgent); } catch { }
        }
        finally
        {
            await _sessionTracker.TrackEndAsync("terminal", sessionId);

            var stopCmd = new ServerToAgent
            {
                Command = new Command
                {
                    CommandId = Guid.NewGuid().ToString(),
                    CommandType = CommandType.DockerExecStop,
                    Params = { { "session_id", sessionId } }
                }
            };
            await _commandPublisher.PublishCommandAsync(serverId, stopCmd.ToByteArray());

            await _audit.AppendAsync(server.ClusterId, ActorType.User, userId.ToString(),
                AuditAction.DockerExecSessionEnded, "Server", serverId.ToString(),
                JsonSerializer.Serialize(new { sessionId, containerId }), ip);

            if (ws.State == WebSocketState.Open || ws.State == WebSocketState.CloseReceived)
            {
                try
                {
                    await ws.CloseAsync(
                        WebSocketCloseStatus.NormalClosure, "Session ended", CancellationToken.None);
                }
                catch { }
            }
        }

        return new EmptyResult();
    }

    private async Task<LicenseLevel> GetEffectiveLicenseLevelAsync(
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
                "Failed to query license for server {ServerId}, falling back to customer level",
                serverId);
        }

        return server.Cluster.Owner.Customer.EffectiveLicenseLevel;
    }

    [GeneratedRegex("^[a-f0-9]{12,64}$")]
    private static partial Regex ContainerIdPattern();

    private static bool IsValidContainerId(string id) =>
        !string.IsNullOrWhiteSpace(id) && ContainerIdPattern().IsMatch(id);
}
