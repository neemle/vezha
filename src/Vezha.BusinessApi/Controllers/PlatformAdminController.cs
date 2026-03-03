using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Vezha.BusinessApi.Dtos;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;

namespace Vezha.BusinessApi.Controllers;

[ApiController]
[Route("api/platform-admin")]
[Authorize]
public class PlatformAdminController : ControllerBase
{
    private readonly IBusinessDbContext _db;
    private readonly IAuditService _audit;

    public PlatformAdminController(IBusinessDbContext db, IAuditService audit)
    {
        _db = db;
        _audit = audit;
    }

    private bool IsPlatformAdmin() => User.FindFirstValue("is_platform_admin") == "true";

    [HttpGet("customers")]
    public async Task<ActionResult<List<CustomerResponse>>> GetCustomers(CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();
        var customers = (await _db.Customers.ToListAsync(ct))
            .Select(c => new CustomerResponse(
                c.Id, c.Name, c.LicenseLevel.ToString(),
                c.LicenseExpiresAt, c.PlatformPaused, c.CreatedAt,
                c.IsInGracePeriod, c.EffectiveLicenseLevel.ToString()))
            .ToList();

        return Ok(customers);
    }

    [HttpPut("customers/{customerId:guid}/license")]
    public async Task<ActionResult<CustomerResponse>> UpdateLicense(
        Guid customerId,
        [FromBody] UpdateLicenseRequest request,
        CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var customer = await _db.Customers.FindAsync(new object[] { customerId }, ct);
        if (customer is null) return NotFound();

        if (!Enum.TryParse<LicenseLevel>(request.LicenseLevel, true, out var level))
            return BadRequest(new { error = "Invalid license level" });

        customer.LicenseLevel = level;
        if (request.LicenseExpiresAt.HasValue)
            customer.LicenseExpiresAt = request.LicenseExpiresAt;

        await _db.SaveChangesAsync(ct);

        return Ok(new CustomerResponse(
            customer.Id, customer.Name, customer.LicenseLevel.ToString(),
            customer.LicenseExpiresAt, customer.PlatformPaused, customer.CreatedAt,
            customer.IsInGracePeriod, customer.EffectiveLicenseLevel.ToString()));
    }

    [HttpPut("customers/{customerId:guid}/pause")]
    public async Task<ActionResult<CustomerResponse>> SetPlatformPause(
        Guid customerId,
        [FromBody] SetPlatformPauseRequest request,
        CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var customer = await _db.Customers.FindAsync(new object[] { customerId }, ct);
        if (customer is null) return NotFound();

        customer.PlatformPaused = request.Paused;
        await _db.SaveChangesAsync(ct);

        return Ok(new CustomerResponse(
            customer.Id, customer.Name, customer.LicenseLevel.ToString(),
            customer.LicenseExpiresAt, customer.PlatformPaused, customer.CreatedAt,
            customer.IsInGracePeriod, customer.EffectiveLicenseLevel.ToString()));
    }

    // ── User-centric endpoints (used by frontend admin UI) ──

    [HttpGet("users")]
    public async Task<ActionResult<List<UserLicenseResponse>>> GetUsers(
        CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var users = await _db.Users
            .Include(u => u.Customer)
            .Include(u => u.OwnedClusters)
            .ToListAsync(ct);

        var result = users.Select(u => MapUserLicense(u)).ToList();
        return Ok(result);
    }

    [HttpPut("users/{userId:guid}/license")]
    public async Task<ActionResult<UserLicenseResponse>> UpdateUserLicense(
        Guid userId,
        [FromBody] UpdateLicenseRequest request,
        CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var user = await _db.Users
            .Include(u => u.Customer)
            .Include(u => u.OwnedClusters)
            .FirstOrDefaultAsync(u => u.Id == userId, ct);
        if (user is null) return NotFound();

        if (!Enum.TryParse<LicenseLevel>(request.LicenseLevel, true, out var level))
            return BadRequest(new { error = "Invalid license level" });

        user.Customer.LicenseLevel = level;
        if (request.LicenseExpiresAt.HasValue)
            user.Customer.LicenseExpiresAt = request.LicenseExpiresAt;

        await _db.SaveChangesAsync(ct);
        return Ok(MapUserLicense(user));
    }

    [HttpPut("users/{userId:guid}/pause")]
    public async Task<ActionResult<UserLicenseResponse>> SetUserPlatformPause(
        Guid userId,
        [FromBody] SetPlatformPauseRequest request,
        CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var user = await _db.Users
            .Include(u => u.Customer)
            .Include(u => u.OwnedClusters)
            .FirstOrDefaultAsync(u => u.Id == userId, ct);
        if (user is null) return NotFound();

        user.Customer.PlatformPaused = request.Paused;
        await _db.SaveChangesAsync(ct);
        return Ok(MapUserLicense(user));
    }

    [HttpPut("users/{userId:guid}/ip-policy")]
    public async Task<ActionResult<UserLicenseResponse>> UpdateUserIpPolicy(
        Guid userId,
        [FromBody] UpdateIpPolicyRequest request,
        CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        if (!Enum.TryParse<IpMismatchPolicy>(request.IpMismatchPolicy, true, out var policy))
            return BadRequest(new { error = "Invalid IP mismatch policy" });

        var user = await _db.Users
            .Include(u => u.Customer)
            .Include(u => u.OwnedClusters)
            .FirstOrDefaultAsync(u => u.Id == userId, ct);
        if (user is null) return NotFound();

        foreach (var cluster in user.OwnedClusters)
            cluster.IpMismatchPolicy = policy;

        await _db.SaveChangesAsync(ct);
        return Ok(MapUserLicense(user));
    }

    // ── Geo-blocks (user-centric overloads) ──

    [HttpGet("geo-blocks/user/{userId:guid}")]
    public async Task<ActionResult<List<GeoBlockResponse>>> GetGeoBlocksByUser(
        Guid userId,
        CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var user = await _db.Users.FindAsync(new object[] { userId }, ct);
        if (user is null) return NotFound();

        var blocks = await _db.GeoBlocks
            .Where(g => g.CustomerId == user.CustomerId)
            .Select(g => new GeoBlockResponse(
                g.Id, g.CustomerId, g.Level.ToString(), g.Code, g.CreatedAt))
            .ToListAsync(ct);

        return Ok(blocks);
    }

    [HttpPost("geo-blocks/by-user")]
    public async Task<ActionResult<GeoBlockResponse>> CreateGeoBlockByUser(
        [FromBody] CreateGeoBlockByUserRequest request,
        CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var user = await _db.Users.FindAsync(new object[] { request.UserId }, ct);
        if (user is null) return BadRequest(new { error = "User not found" });

        if (!Enum.TryParse<GeoBlockLevel>(request.Level, true, out var level))
            return BadRequest(new { error = "Invalid geo block level" });

        var block = new GeoBlock
        {
            Id = Guid.NewGuid(),
            CustomerId = user.CustomerId,
            Level = level,
            Code = request.Code,
            CreatedAt = DateTime.UtcNow
        };

        _db.GeoBlocks.Add(block);
        await _db.SaveChangesAsync(ct);

        return CreatedAtAction(
            nameof(GetGeoBlocksByUser),
            new { userId = request.UserId },
            new GeoBlockResponse(
                block.Id, block.CustomerId, block.Level.ToString(),
                block.Code, block.CreatedAt));
    }

    private static UserLicenseResponse MapUserLicense(User user)
    {
        var firstCluster = user.OwnedClusters.FirstOrDefault();
        return new UserLicenseResponse(
            user.Id, user.Email, user.Name,
            user.Customer.LicenseLevel.ToString(),
            user.Customer.LicenseExpiresAt,
            user.Customer.PlatformPaused,
            firstCluster?.IpMismatchPolicy.ToString() ?? "Allow",
            user.CreatedAt,
            user.Customer.IsInGracePeriod,
            user.Customer.EffectiveLicenseLevel.ToString());
    }

    // ── Customer-centric endpoints (existing) ──

    [HttpGet("geo-blocks/{customerId:guid}")]
    public async Task<ActionResult<List<GeoBlockResponse>>> GetGeoBlocks(
        Guid customerId,
        CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var blocks = await _db.GeoBlocks
            .Where(g => g.CustomerId == customerId)
            .Select(g => new GeoBlockResponse(
                g.Id, g.CustomerId, g.Level.ToString(), g.Code, g.CreatedAt))
            .ToListAsync(ct);

        return Ok(blocks);
    }

    [HttpPost("geo-blocks")]
    public async Task<ActionResult<GeoBlockResponse>> CreateGeoBlock(
        [FromBody] CreateGeoBlockRequest request,
        CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var customer = await _db.Customers.FindAsync(new object[] { request.CustomerId }, ct);
        if (customer is null) return BadRequest(new { error = "Customer not found" });

        if (!Enum.TryParse<GeoBlockLevel>(request.Level, true, out var level))
            return BadRequest(new { error = "Invalid geo block level" });

        var block = new GeoBlock
        {
            Id = Guid.NewGuid(),
            CustomerId = request.CustomerId,
            Level = level,
            Code = request.Code,
            CreatedAt = DateTime.UtcNow
        };

        _db.GeoBlocks.Add(block);
        await _db.SaveChangesAsync(ct);

        return CreatedAtAction(nameof(GetGeoBlocks), new { customerId = block.CustomerId },
            new GeoBlockResponse(
                block.Id, block.CustomerId, block.Level.ToString(),
                block.Code, block.CreatedAt));
    }

    [HttpDelete("geo-blocks/{id:guid}")]
    public async Task<IActionResult> DeleteGeoBlock(Guid id, CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var block = await _db.GeoBlocks.FindAsync(new object[] { id }, ct);
        if (block is null) return NotFound();

        _db.GeoBlocks.Remove(block);
        await _db.SaveChangesAsync(ct);

        return NoContent();
    }

    // ── License management ──

    [HttpGet("customers/{customerId:guid}/licenses")]
    public async Task<ActionResult<List<LicenseResponse>>> GetLicenses(
        Guid customerId, CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var licenses = await _db.Licenses
            .Where(l => l.CustomerId == customerId && l.DeletedAt == null)
            .OrderByDescending(l => l.CreatedAt)
            .Select(l => MapLicense(l))
            .ToListAsync(ct);

        return Ok(licenses);
    }

    [HttpPost("licenses")]
    public async Task<ActionResult<LicenseResponse>> CreateLicense(
        [FromBody] CreateLicenseRequest request, CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var customer = await _db.Customers
            .FindAsync(new object[] { request.CustomerId }, ct);
        if (customer is null)
            return BadRequest(new { error = "Customer not found" });

        if (!Enum.TryParse<LicenseLevel>(request.Level, true, out var level)
            || level == LicenseLevel.Unspecified)
            return BadRequest(new { error = "Invalid license level" });

        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        var startDate = request.StartDate ?? today.AddDays(1);
        if (startDate < today)
            return BadRequest(new { error = "Start date cannot be in the past" });

        var adminId = GetUserId();
        var license = new License
        {
            Id = Guid.NewGuid(),
            CustomerId = request.CustomerId,
            Level = level,
            StartDate = startDate,
            DurationMonths = request.DurationMonths,
            EndDate = startDate.AddMonths(request.DurationMonths),
            CreatedByUserId = adminId,
            CreatedAt = DateTime.UtcNow
        };

        _db.Licenses.Add(license);
        await _db.SaveChangesAsync(ct);

        return CreatedAtAction(
            nameof(GetLicenses),
            new { customerId = license.CustomerId },
            MapLicense(license));
    }

    [HttpPut("licenses/{licenseId:guid}/pause")]
    public async Task<ActionResult<LicenseResponse>> PauseLicense(
        Guid licenseId,
        [FromBody] PauseLicenseRequest request,
        CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var license = await _db.Licenses
            .FindAsync(new object[] { licenseId }, ct);
        if (license is null) return NotFound();

        if (license.PausedAt is not null)
            return BadRequest(new { error = "License is already paused" });

        license.PausedAt = DateTime.UtcNow;
        license.PauseReason = request.Reason;
        await _db.SaveChangesAsync(ct);

        await AuditLicenseActionAsync(
            licenseId, "pause",
            JsonSerializer.Serialize(new { reason = request.Reason }),
            ct);

        return Ok(MapLicense(license));
    }

    [HttpPut("licenses/{licenseId:guid}/unpause")]
    public async Task<ActionResult<LicenseResponse>> UnpauseLicense(
        Guid licenseId, CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var license = await _db.Licenses
            .FindAsync(new object[] { licenseId }, ct);
        if (license is null) return NotFound();

        if (license.PausedAt is null)
            return BadRequest(new { error = "License is not paused" });

        if (license.CancelledAt is not null)
            return BadRequest(new { error = "Cannot unpause a cancelled license" });

        license.PausedAt = null;
        license.PauseReason = null;
        await _db.SaveChangesAsync(ct);

        await AuditLicenseActionAsync(licenseId, "unpause", null, ct);

        return Ok(MapLicense(license));
    }

    [HttpPut("licenses/{licenseId:guid}/cancel")]
    public async Task<ActionResult<LicenseResponse>> CancelLicense(
        Guid licenseId,
        [FromBody] CancelLicenseRequest request,
        CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        if (!Enum.TryParse<CancelLicenseReason>(request.Reason, true, out var reason))
            return BadRequest(new { error = "Invalid cancel reason" });

        if (reason == CancelLicenseReason.Other
            && string.IsNullOrWhiteSpace(request.Comment))
            return BadRequest(new { error = "Comment is required for Other reason" });

        var license = await _db.Licenses
            .FindAsync(new object[] { licenseId }, ct);
        if (license is null) return NotFound();

        if (license.CancelledAt is not null)
            return BadRequest(new { error = "License is already cancelled" });

        license.CancelledAt = DateTime.UtcNow;
        license.CancelReason = reason;
        license.CancelComment = request.Comment;

        var assignments = await _db.ServerLicenseAssignments
            .Where(a => a.LicenseId == licenseId && a.DeactivatedAt == null)
            .ToListAsync(ct);
        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        foreach (var a in assignments)
            a.DeactivatedAt = today;

        await _db.SaveChangesAsync(ct);

        var meta = JsonSerializer.Serialize(new
        {
            reason = reason.ToString(),
            comment = request.Comment
        });
        await AuditLicenseActionAsync(
            licenseId, AuditAction.LicenseCancel, meta, ct);

        return Ok(MapLicense(license));
    }

    [HttpDelete("licenses/{licenseId:guid}")]
    public async Task<IActionResult> DeleteLicense(
        Guid licenseId, CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var license = await _db.Licenses
            .FindAsync(new object[] { licenseId }, ct);
        if (license is null) return NotFound();

        if (license.DeletedAt is not null)
            return BadRequest(new { error = "License is already deleted" });

        license.DeletedAt = DateTime.UtcNow;

        var assignments = await _db.ServerLicenseAssignments
            .Where(a => a.LicenseId == licenseId && a.DeactivatedAt == null)
            .ToListAsync(ct);
        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        foreach (var a in assignments)
            a.DeactivatedAt = today;

        await _db.SaveChangesAsync(ct);

        await AuditLicenseActionAsync(
            licenseId, AuditAction.LicenseDelete, null, ct);

        return NoContent();
    }

    // ── Issue license to server ──

    [HttpPost("servers/{serverId:guid}/issue-license")]
    public async Task<ActionResult<LicenseResponse>> IssueLicenseToServer(
        Guid serverId,
        [FromBody] IssueLicenseToServerRequest request,
        CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var server = await _db.Servers
            .Include(s => s.Cluster).ThenInclude(c => c.Owner)
            .FirstOrDefaultAsync(s => s.Id == serverId, ct);
        if (server is null) return NotFound();

        if (!Enum.TryParse<LicenseLevel>(request.Level, true, out var level)
            || level == LicenseLevel.Unspecified)
            return BadRequest(new { error = "Invalid license level" });

        if (request.EndDate <= request.StartDate)
            return BadRequest(new { error = "End date must be after start date" });

        var adminId = GetUserId();
        var months = ((request.EndDate.Year - request.StartDate.Year) * 12)
            + request.EndDate.Month - request.StartDate.Month;
        if (months < 1) months = 1;

        var license = new License
        {
            Id = Guid.NewGuid(),
            CustomerId = server.Cluster.Owner.CustomerId,
            Level = level,
            StartDate = request.StartDate,
            DurationMonths = months,
            EndDate = request.EndDate,
            CreatedByUserId = adminId,
            CreatedAt = DateTime.UtcNow
        };
        _db.Licenses.Add(license);

        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        var assignment = new ServerLicenseAssignment
        {
            Id = Guid.NewGuid(),
            ServerId = serverId,
            LicenseId = license.Id,
            ActivatesAt = request.StartDate,
            IsPending = request.StartDate > today
        };
        _db.ServerLicenseAssignments.Add(assignment);

        if (!assignment.IsPending)
        {
            var existing = await _db.ServerLicenseAssignments
                .Where(a => a.ServerId == serverId
                    && !a.IsPending && a.DeactivatedAt == null
                    && a.Id != assignment.Id)
                .ToListAsync(ct);
            foreach (var e in existing)
                e.DeactivatedAt = today;
        }

        await _db.SaveChangesAsync(ct);

        if (!assignment.IsPending)
            await UpsertDailyLogAsync(serverId, license, today, ct);

        var meta = JsonSerializer.Serialize(new
        {
            serverId, serverName = server.Name,
            level = request.Level,
        });
        await _audit.AppendAsync(
            server.Cluster.Id, ActorType.User,
            adminId.ToString(), AuditAction.LicenseChange,
            "License", license.Id.ToString(), meta, ct: ct);

        return CreatedAtAction(
            nameof(GetClusters), null, MapLicense(license));
    }

    // ── Admin cluster drill-down ──

    [HttpGet("clusters")]
    public async Task<ActionResult<List<AdminClusterDetailResponse>>> GetClusters(
        CancellationToken ct)
    {
        if (!IsPlatformAdmin()) return Forbid();

        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        var clusters = await _db.Clusters
            .Include(c => c.Owner).ThenInclude(u => u.Customer)
            .Include(c => c.Servers)
            .OrderBy(c => c.Name)
            .ToListAsync(ct);

        var allAssignments = await _db.ServerLicenseAssignments
            .Include(a => a.License)
            .Where(a => !a.IsPending && a.DeactivatedAt == null
                && a.License.DeletedAt == null)
            .ToListAsync(ct);

        var result = clusters.Select(c => MapClusterDetail(c, allAssignments))
            .ToList();

        return Ok(result);
    }

    private async Task UpsertDailyLogAsync(
        Guid serverId, License license,
        DateOnly date, CancellationToken ct)
    {
        var log = await _db.DailyLicenseLogs
            .FirstOrDefaultAsync(l =>
                l.ServerId == serverId && l.Date == date, ct);

        if (log is not null)
        {
            log.LicenseId = license.Id;
            log.Level = license.Level;
        }
        else
        {
            _db.DailyLicenseLogs.Add(new DailyLicenseLog
            {
                Id = Guid.NewGuid(),
                ServerId = serverId,
                LicenseId = license.Id,
                Date = date,
                Level = license.Level
            });
        }

        await _db.SaveChangesAsync(ct);
    }

    private async Task AuditLicenseActionAsync(
        Guid licenseId, string action,
        string? metadataJson, CancellationToken ct)
    {
        await AuditLicenseActionAsync(
            licenseId, AuditAction.LicenseChange, metadataJson
            ?? JsonSerializer.Serialize(new { action }), ct);
    }

    private async Task AuditLicenseActionAsync(
        Guid licenseId, AuditAction auditAction,
        string? metadataJson, CancellationToken ct)
    {
        var clusterIds = await _db.ServerLicenseAssignments
            .Include(a => a.Server)
            .Where(a => a.LicenseId == licenseId)
            .Select(a => a.Server.ClusterId)
            .Distinct()
            .ToListAsync(ct);

        var userId = GetUserId().ToString();
        foreach (var cid in clusterIds)
        {
            await _audit.AppendAsync(
                cid, ActorType.User, userId,
                auditAction, "License",
                licenseId.ToString(), metadataJson, ct: ct);
        }
    }

    private Guid GetUserId() =>
        Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);

    private static LicenseResponse MapLicense(License l) =>
        new(l.Id, l.CustomerId, l.Level.ToString(),
            l.StartDate, l.DurationMonths, l.EndDate,
            l.PausedAt, l.PauseReason,
            l.CreatedByUserId, l.CreatedAt, l.IsActive,
            l.CancelledAt, l.CancelReason?.ToString(),
            l.CancelComment, l.DeletedAt);

    private static AdminClusterDetailResponse MapClusterDetail(
        Cluster c, List<ServerLicenseAssignment> assignments)
    {
        var customerLevel = c.Owner.Customer.EffectiveLicenseLevel;
        var servers = c.Servers.Select(s =>
        {
            var best = assignments
                .Where(a => a.ServerId == s.Id && a.License.IsActive)
                .OrderByDescending(a => a.License.Level)
                .FirstOrDefault();
            var assignmentLevel = best?.License.Level
                ?? LicenseLevel.Unspecified;
            var effective = (LicenseLevel)Math.Max(
                (int)assignmentLevel, (int)customerLevel);
            return new AdminServerSummary(
                s.Id, s.Name, s.Hostname, s.Os, s.LastSeenAt,
                effective.ToString(), best?.LicenseId);
        }).ToList();

        return new AdminClusterDetailResponse(
            c.Id, c.Name, c.OwnerId, c.Owner.Email,
            c.Owner.CustomerId, c.Owner.Customer.Name,
            c.CreatedAt, servers);
    }
}
