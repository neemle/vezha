using System.Security.Claims;
using System.Text.Json;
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
public class ServiceController : ControllerBase
{
    private readonly IBusinessDbContext _db;
    private readonly ILiveViewPublisher _liveViewPublisher;
    private readonly ICommandPublisher _commandPublisher;
    private readonly ICommandResultStore _commandResultStore;
    private readonly IAuditService _audit;
    private readonly ILogger<ServiceController> _logger;

    private static readonly TimeSpan CommandTimeout = TimeSpan.FromSeconds(15);

    public ServiceController(
        IBusinessDbContext db,
        ILiveViewPublisher liveViewPublisher,
        ICommandPublisher commandPublisher,
        ICommandResultStore commandResultStore,
        IAuditService audit,
        ILogger<ServiceController> logger)
    {
        _db = db;
        _liveViewPublisher = liveViewPublisher;
        _commandPublisher = commandPublisher;
        _commandResultStore = commandResultStore;
        _audit = audit;
        _logger = logger;
    }

    [HttpGet("{serverId:guid}/services")]
    public async Task<IActionResult> GetServices(Guid serverId, CancellationToken ct)
    {
        var authResult = await AuthorizeAndCheckLicenseAsync(serverId, ct);
        if (authResult.Error is not null) return authResult.Error;

        var latest = await _liveViewPublisher.GetLatestSampleAsync(serverId, ct);
        if (latest is null)
            return Ok(Array.Empty<object>());

        var sample = TelemetrySample.Parser.ParseFrom(latest);
        var services = MapServices(sample);
        return Ok(services);
    }

    [HttpPost("{serverId:guid}/services/{serviceName}/start")]
    public async Task<IActionResult> StartService(
        Guid serverId, string serviceName, CancellationToken ct)
    {
        return await ExecuteServiceActionAsync(
            serverId, serviceName, CommandType.StartService, AuditAction.ServiceStart, ct);
    }

    [HttpPost("{serverId:guid}/services/{serviceName}/stop")]
    public async Task<IActionResult> StopService(
        Guid serverId, string serviceName, CancellationToken ct)
    {
        var authResult = await AuthorizeAndCheckLicenseAsync(serverId, ct);
        if (authResult.Error is not null) return authResult.Error;

        if (string.IsNullOrWhiteSpace(serviceName))
            return BadRequest(new { error = "Service name is required" });

        if (await IsAgentServiceAsync(serverId, serviceName, ct))
            return BadRequest(new { error = "Cannot stop the Vezha agent service" });

        return await SendCommandAndWaitAsync(
            serverId, serviceName, CommandType.StopService,
            AuditAction.ServiceStop, authResult.Server!, ct);
    }

    [HttpPost("{serverId:guid}/services/{serviceName}/restart")]
    public async Task<IActionResult> RestartService(
        Guid serverId, string serviceName, CancellationToken ct)
    {
        return await ExecuteServiceActionAsync(
            serverId, serviceName, CommandType.RestartService, AuditAction.ServiceRestart, ct);
    }

    private async Task<IActionResult> ExecuteServiceActionAsync(
        Guid serverId, string serviceName,
        CommandType commandType, AuditAction auditAction, CancellationToken ct)
    {
        var authResult = await AuthorizeAndCheckLicenseAsync(serverId, ct);
        if (authResult.Error is not null) return authResult.Error;

        if (string.IsNullOrWhiteSpace(serviceName))
            return BadRequest(new { error = "Service name is required" });

        return await SendCommandAndWaitAsync(
            serverId, serviceName, commandType, auditAction, authResult.Server!, ct);
    }

    private async Task<IActionResult> SendCommandAndWaitAsync(
        Guid serverId, string serviceName,
        CommandType commandType, AuditAction auditAction,
        Domain.Entities.Server server, CancellationToken ct)
    {
        var userId = GetUserId();
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var commandId = Guid.NewGuid().ToString();

        var cmd = new ServerToAgent
        {
            Command = new Command
            {
                CommandId = commandId,
                CommandType = commandType,
                Params = { { "service_name", serviceName } }
            }
        };

        await _commandPublisher.PublishCommandAsync(serverId, cmd.ToByteArray(), ct);

        await _audit.AppendAsync(
            server.ClusterId, ActorType.User, userId.ToString(),
            auditAction, "Server", serverId.ToString(),
            JsonSerializer.Serialize(new { service_name = serviceName }),
            ip, ct);

        var resultBytes = await _commandResultStore.WaitAsync(commandId, CommandTimeout, ct);
        if (resultBytes is null)
            return StatusCode(504, new { error = "Command timed out waiting for agent response" });

        var result = CommandResult.Parser.ParseFrom(resultBytes);
        return Ok(new
        {
            success = result.Success,
            output = result.Output,
            error = result.Error
        });
    }

    private async Task<bool> IsAgentServiceAsync(
        Guid serverId, string serviceName, CancellationToken ct)
    {
        var latest = await _liveViewPublisher.GetLatestSampleAsync(serverId, ct);
        if (latest is null) return false;

        var sample = TelemetrySample.Parser.ParseFrom(latest);
        return sample.Services.Any(s =>
            s.Name == serviceName && s.IsAgent);
    }

    private async Task<AuthorizationResult> AuthorizeAndCheckLicenseAsync(
        Guid serverId, CancellationToken ct)
    {
        var userId = GetUserId();
        var isPlatformAdmin = IsPlatformAdmin();

        var server = await _db.Servers
            .Include(s => s.Cluster).ThenInclude(c => c.Owner).ThenInclude(u => u.Customer)
            .FirstOrDefaultAsync(s => s.Id == serverId, ct);

        if (server is null)
            return new AuthorizationResult(NotFound());

        if (!isPlatformAdmin && server.Cluster.OwnerId != userId)
        {
            var grant = await _db.ClusterAccessGrants
                .FirstOrDefaultAsync(g => g.ClusterId == server.ClusterId && g.UserId == userId, ct);
            if (grant is null || grant.Role > ClusterRole.Admin)
                return new AuthorizationResult(Forbid());
        }

        var effectiveLevel = await GetEffectiveLicenseLevelAsync(serverId, server, ct);
        if (effectiveLevel < LicenseLevel.Level720)
            return new AuthorizationResult(
                StatusCode(403, new { error = "License level 720+ required for service management" }));

        return new AuthorizationResult(server);
    }

    private Guid GetUserId() => Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
    private bool IsPlatformAdmin() => User.FindFirstValue("is_platform_admin") == "true";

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

        return server.Cluster?.Owner?.Customer?.EffectiveLicenseLevel
            ?? LicenseLevel.Level360;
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

    private record AuthorizationResult
    {
        public IActionResult? Error { get; }
        public Domain.Entities.Server? Server { get; }

        public AuthorizationResult(IActionResult error) => Error = error;
        public AuthorizationResult(Domain.Entities.Server server) => Server = server;
    }
}
