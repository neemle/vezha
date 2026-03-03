using System.Security.Claims;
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
public partial class DockerController : ControllerBase
{
    private readonly IBusinessDbContext _db;
    private readonly ILiveViewPublisher _liveViewPublisher;
    private readonly ICommandPublisher _commandPublisher;
    private readonly ICommandResultStore _commandResultStore;
    private readonly IAuditService _audit;
    private readonly ILogger<DockerController> _logger;

    private static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan LongTimeout = TimeSpan.FromSeconds(30);

    public DockerController(
        IBusinessDbContext db,
        ILiveViewPublisher liveViewPublisher,
        ICommandPublisher commandPublisher,
        ICommandResultStore commandResultStore,
        IAuditService audit,
        ILogger<DockerController> logger)
    {
        _db = db;
        _liveViewPublisher = liveViewPublisher;
        _commandPublisher = commandPublisher;
        _commandResultStore = commandResultStore;
        _audit = audit;
        _logger = logger;
    }

    [HttpGet("{serverId:guid}/docker/containers")]
    public async Task<IActionResult> GetContainers(
        Guid serverId, CancellationToken ct)
    {
        var authResult = await AuthorizeAndCheckLicenseAsync(serverId, ct);
        if (authResult.Error is not null) return authResult.Error;

        var latest = await _liveViewPublisher.GetLatestSampleAsync(serverId, ct);
        if (latest is null)
            return Ok(Array.Empty<object>());

        var sample = TelemetrySample.Parser.ParseFrom(latest);
        var containers = MapContainers(sample);
        return Ok(containers);
    }

    [HttpPost("{serverId:guid}/docker/containers/{containerId}/start")]
    public async Task<IActionResult> StartContainer(
        Guid serverId, string containerId, CancellationToken ct)
    {
        return await ExecuteContainerActionAsync(
            serverId, containerId, CommandType.DockerContainerStart,
            AuditAction.DockerContainerStart, DefaultTimeout, ct);
    }

    [HttpPost("{serverId:guid}/docker/containers/{containerId}/stop")]
    public async Task<IActionResult> StopContainer(
        Guid serverId, string containerId, CancellationToken ct)
    {
        return await ExecuteContainerActionAsync(
            serverId, containerId, CommandType.DockerContainerStop,
            AuditAction.DockerContainerStop, LongTimeout, ct);
    }

    [HttpPost("{serverId:guid}/docker/containers/{containerId}/restart")]
    public async Task<IActionResult> RestartContainer(
        Guid serverId, string containerId, CancellationToken ct)
    {
        return await ExecuteContainerActionAsync(
            serverId, containerId, CommandType.DockerContainerRestart,
            AuditAction.DockerContainerRestart, LongTimeout, ct);
    }

    [HttpGet("{serverId:guid}/docker/containers/{containerId}/logs")]
    public async Task<IActionResult> GetContainerLogs(
        Guid serverId, string containerId,
        [FromQuery] int tail = 1000, CancellationToken ct = default)
    {
        var authResult = await AuthorizeAndCheckLicenseAsync(serverId, ct);
        if (authResult.Error is not null) return authResult.Error;

        if (!IsValidContainerId(containerId))
            return BadRequest(new { error = "Invalid container ID format" });

        var userId = GetUserId();
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var commandId = Guid.NewGuid().ToString();

        var cmd = new ServerToAgent
        {
            Command = new Command
            {
                CommandId = commandId,
                CommandType = CommandType.DockerContainerLogs,
                Params =
                {
                    { "container_id", containerId },
                    { "tail", tail.ToString() }
                }
            }
        };

        await _commandPublisher.PublishCommandAsync(serverId, cmd.ToByteArray(), ct);

        await _audit.AppendAsync(
            authResult.Server!.ClusterId, ActorType.User, userId.ToString(),
            AuditAction.DockerContainerLogs, "Server", serverId.ToString(),
            JsonSerializer.Serialize(new { container_id = containerId, tail }),
            ip, ct);

        var resultBytes = await _commandResultStore.WaitAsync(commandId, LongTimeout, ct);
        if (resultBytes is null)
            return StatusCode(504, new { error = "Command timed out waiting for agent response" });

        var result = CommandResult.Parser.ParseFrom(resultBytes);
        return Ok(new { success = result.Success, output = result.Output, error = result.Error });
    }

    [HttpPost("{serverId:guid}/docker/images/prune")]
    public async Task<IActionResult> PruneImages(
        Guid serverId, CancellationToken ct)
    {
        var authResult = await AuthorizeAndCheckLicenseAsync(serverId, ct);
        if (authResult.Error is not null) return authResult.Error;

        var userId = GetUserId();
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var commandId = Guid.NewGuid().ToString();

        var cmd = new ServerToAgent
        {
            Command = new Command
            {
                CommandId = commandId,
                CommandType = CommandType.DockerImagePrune
            }
        };

        await _commandPublisher.PublishCommandAsync(serverId, cmd.ToByteArray(), ct);

        await _audit.AppendAsync(
            authResult.Server!.ClusterId, ActorType.User, userId.ToString(),
            AuditAction.DockerImagePrune, "Server", serverId.ToString(),
            null, ip, ct);

        var resultBytes = await _commandResultStore.WaitAsync(commandId, LongTimeout, ct);
        if (resultBytes is null)
            return StatusCode(504, new { error = "Command timed out waiting for agent response" });

        var result = CommandResult.Parser.ParseFrom(resultBytes);
        return Ok(new { success = result.Success, output = result.Output, error = result.Error });
    }

    private async Task<IActionResult> ExecuteContainerActionAsync(
        Guid serverId, string containerId,
        CommandType commandType, AuditAction auditAction,
        TimeSpan timeout, CancellationToken ct)
    {
        var authResult = await AuthorizeAndCheckLicenseAsync(serverId, ct);
        if (authResult.Error is not null) return authResult.Error;

        if (!IsValidContainerId(containerId))
            return BadRequest(new { error = "Invalid container ID format" });

        var userId = GetUserId();
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var commandId = Guid.NewGuid().ToString();

        var cmd = new ServerToAgent
        {
            Command = new Command
            {
                CommandId = commandId,
                CommandType = commandType,
                Params = { { "container_id", containerId } }
            }
        };

        await _commandPublisher.PublishCommandAsync(serverId, cmd.ToByteArray(), ct);

        await _audit.AppendAsync(
            authResult.Server!.ClusterId, ActorType.User, userId.ToString(),
            auditAction, "Server", serverId.ToString(),
            JsonSerializer.Serialize(new { container_id = containerId }),
            ip, ct);

        var resultBytes = await _commandResultStore.WaitAsync(commandId, timeout, ct);
        if (resultBytes is null)
            return StatusCode(504, new { error = "Command timed out waiting for agent response" });

        var result = CommandResult.Parser.ParseFrom(resultBytes);
        return Ok(new { success = result.Success, output = result.Output, error = result.Error });
    }

    private async Task<AuthResult> AuthorizeAndCheckLicenseAsync(
        Guid serverId, CancellationToken ct)
    {
        var userId = GetUserId();
        var isPlatformAdmin = IsPlatformAdmin();

        var server = await _db.Servers
            .Include(s => s.Cluster).ThenInclude(c => c.Owner).ThenInclude(u => u.Customer)
            .FirstOrDefaultAsync(s => s.Id == serverId, ct);

        if (server is null)
            return new AuthResult(NotFound());

        if (!isPlatformAdmin && server.Cluster.OwnerId != userId)
        {
            var grant = await _db.ClusterAccessGrants
                .FirstOrDefaultAsync(g => g.ClusterId == server.ClusterId && g.UserId == userId, ct);
            if (grant is null || grant.Role > ClusterRole.Admin)
                return new AuthResult(Forbid());
        }

        var effectiveLevel = await GetEffectiveLicenseLevelAsync(serverId, server, ct);
        if (effectiveLevel < LicenseLevel.Total)
            return new AuthResult(
                StatusCode(403, new { error = "Total license required for Docker management" }));

        return new AuthResult(server);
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

    [GeneratedRegex("^[a-f0-9]{12,64}$")]
    private static partial Regex ContainerIdPattern();

    private static bool IsValidContainerId(string id) =>
        !string.IsNullOrWhiteSpace(id) && ContainerIdPattern().IsMatch(id);

    private record AuthResult
    {
        public IActionResult? Error { get; }
        public Domain.Entities.Server? Server { get; }

        public AuthResult(IActionResult error) => Error = error;
        public AuthResult(Domain.Entities.Server server) => Server = server;
    }
}
