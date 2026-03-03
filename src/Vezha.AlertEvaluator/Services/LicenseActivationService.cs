using Microsoft.EntityFrameworkCore;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;

namespace Vezha.AlertEvaluator.Services;

public class LicenseActivationService : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<LicenseActivationService> _logger;

    public LicenseActivationService(
        IServiceScopeFactory scopeFactory,
        ILogger<LicenseActivationService> logger)
    {
        _scopeFactory = scopeFactory;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var now = DateTime.UtcNow;
            var nextMidnight = now.Date.AddDays(1);
            var delay = nextMidnight - now;

            _logger.LogInformation(
                "Next license activation run in {Delay}", delay);
            await Task.Delay(delay, stoppingToken);

            try
            {
                await RunActivationAsync(stoppingToken);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error in license activation job");
            }
        }
    }

    public async Task RunActivationAsync(CancellationToken ct)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider
            .GetRequiredService<IBusinessDbContext>();
        var metricsWriter = scope.ServiceProvider
            .GetRequiredService<IMetricsWriter>();

        var today = DateOnly.FromDateTime(DateTime.UtcNow);

        await ActivatePendingAssignmentsAsync(db, today, ct);
        await DeactivateExpiredAssignmentsAsync(db, today, ct);
        await WriteDailyLogsAsync(db, today, ct);
        await WriteLicenseExpiryMetricsAsync(db, metricsWriter, today, ct);

        _logger.LogInformation(
            "License activation completed for {Date}", today);
    }

    private async Task ActivatePendingAssignmentsAsync(
        IBusinessDbContext db, DateOnly today, CancellationToken ct)
    {
        var pending = await db.ServerLicenseAssignments
            .Include(a => a.License)
            .Where(a => a.IsPending && a.ActivatesAt <= today
                && a.DeactivatedAt == null)
            .ToListAsync(ct);

        foreach (var assignment in pending)
        {
            var current = await db.ServerLicenseAssignments
                .Where(a => a.ServerId == assignment.ServerId
                    && !a.IsPending && a.DeactivatedAt == null
                    && a.Id != assignment.Id)
                .ToListAsync(ct);

            foreach (var c in current)
                c.DeactivatedAt = today;

            assignment.IsPending = false;
        }

        await db.SaveChangesAsync(ct);
        _logger.LogInformation(
            "Activated {Count} pending assignments", pending.Count);
    }

    private async Task DeactivateExpiredAssignmentsAsync(
        IBusinessDbContext db, DateOnly today, CancellationToken ct)
    {
        var expired = await db.ServerLicenseAssignments
            .Include(a => a.License)
            .Where(a => !a.IsPending && a.DeactivatedAt == null
                && a.License.EndDate < today)
            .ToListAsync(ct);

        foreach (var a in expired)
            a.DeactivatedAt = today;

        await db.SaveChangesAsync(ct);
        _logger.LogInformation(
            "Deactivated {Count} expired assignments", expired.Count);
    }

    private async Task WriteDailyLogsAsync(
        IBusinessDbContext db, DateOnly today, CancellationToken ct)
    {
        var servers = await db.Servers
            .Include(s => s.Cluster).ThenInclude(c => c.Owner)
                .ThenInclude(u => u.Customer)
            .ToListAsync(ct);
        var activeAssignments = await db.ServerLicenseAssignments
            .Include(a => a.License)
            .Where(a => !a.IsPending && a.DeactivatedAt == null
                && a.License.CancelledAt == null)
            .ToListAsync(ct);

        var existingLogs = await db.DailyLicenseLogs
            .Where(l => l.Date == today)
            .Select(l => l.ServerId)
            .ToListAsync(ct);

        foreach (var server in servers)
        {
            if (existingLogs.Contains(server.Id)) continue;

            var best = activeAssignments
                .Where(a => a.ServerId == server.Id
                    && a.License.IsActive)
                .OrderByDescending(a => a.License.Level)
                .FirstOrDefault();

            var assignmentLevel = best?.License.Level
                ?? LicenseLevel.Unspecified;
            var customerLevel = server.Cluster.Owner.Customer
                .EffectiveLicenseLevel;
            var effective = (LicenseLevel)Math.Max(
                (int)assignmentLevel, (int)customerLevel);

            db.DailyLicenseLogs.Add(new DailyLicenseLog
            {
                Id = Guid.NewGuid(),
                ServerId = server.Id,
                LicenseId = best?.LicenseId,
                Date = today,
                Level = effective
            });
        }

        await db.SaveChangesAsync(ct);
    }

    private async Task WriteLicenseExpiryMetricsAsync(
        IBusinessDbContext db, IMetricsWriter metricsWriter,
        DateOnly today, CancellationToken ct)
    {
        var activeAssignments = await db.ServerLicenseAssignments
            .Include(a => a.License)
            .Where(a => !a.IsPending && a.DeactivatedAt == null
                && a.License.PausedAt == null)
            .ToListAsync(ct);

        var now = DateTime.UtcNow;
        var rows = activeAssignments
            .Where(a => a.License.IsActive)
            .Select(a => new HostMetricRow(
                now, a.ServerId,
                "license.days_until_expiry", null,
                (a.License.EndDate.DayNumber - today.DayNumber)))
            .ToList();

        if (rows.Count > 0)
            await metricsWriter.WriteHostMetricsAsync(rows, ct);

        _logger.LogInformation(
            "Wrote {Count} license expiry metrics", rows.Count);
    }
}
