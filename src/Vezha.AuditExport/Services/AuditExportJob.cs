using System.Globalization;
using System.IO.Compression;
using CsvHelper;
using Microsoft.EntityFrameworkCore;
using Vezha.Domain.Interfaces;

namespace Vezha.AuditExport.Services;

public class AuditExportJob : BackgroundService
{
    private static readonly Prometheus.Counter AuditExportsTotal = Prometheus.Metrics
        .CreateCounter("vezha_audit_exports_total", "Total audit export ZIP files created");

    private readonly IServiceScopeFactory _scopeFactory;
    private readonly IAuditExportStorage _storage;
    private readonly int _retentionDays;
    private readonly ILogger<AuditExportJob> _logger;

    public AuditExportJob(
        IServiceScopeFactory scopeFactory,
        IAuditExportStorage storage,
        IConfiguration configuration,
        ILogger<AuditExportJob> logger)
    {
        _scopeFactory = scopeFactory;
        _storage = storage;
        _retentionDays = configuration.GetValue("AUDIT_DB_RETENTION_DAYS", 30);
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Wait for initial delay after startup
        await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var now = DateTime.UtcNow;
                var nextRun = now.Date.AddDays(1).AddHours(2); // Run at 2 AM UTC
                var delay = nextRun - now;
                if (delay > TimeSpan.Zero)
                    await Task.Delay(delay, stoppingToken);

                await ExportPreviousDayAsync(stoppingToken);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Audit export job failed");
                await Task.Delay(TimeSpan.FromMinutes(5), stoppingToken);
            }
        }
    }

    public async Task ExportPreviousDayAsync(CancellationToken ct)
    {
        var yesterday = DateTime.UtcNow.Date.AddDays(-1);
        var dayEnd = yesterday.AddDays(1);

        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<IBusinessDbContext>();

        var clusterIds = await db.AuditLogs
            .Where(a => a.CreatedAt >= yesterday && a.CreatedAt < dayEnd)
            .Select(a => a.ClusterId)
            .Distinct()
            .ToListAsync(ct);

        foreach (var clusterId in clusterIds)
        {
            var logs = await db.AuditLogs
                .Where(a => a.ClusterId == clusterId && a.CreatedAt >= yesterday && a.CreatedAt < dayEnd)
                .OrderBy(a => a.CreatedAt)
                .ToListAsync(ct);

            if (logs.Count == 0) continue;

            using var ms = new MemoryStream();
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                var entry = zip.CreateEntry("audit.csv");
                using var entryStream = entry.Open();
                using var writer = new StreamWriter(entryStream);
                using var csv = new CsvWriter(writer, CultureInfo.InvariantCulture);

                csv.WriteHeader<AuditCsvRow>();
                await csv.NextRecordAsync();

                foreach (var log in logs)
                {
                    csv.WriteRecord(new AuditCsvRow
                    {
                        Id = log.Id,
                        ClusterId = log.ClusterId,
                        ActorType = log.ActorType.ToString(),
                        ActorId = log.ActorId,
                        Action = log.Action.ToString(),
                        ResourceType = log.ResourceType,
                        ResourceId = log.ResourceId,
                        Metadata = log.MetadataJson ?? "",
                        Ip = log.Ip ?? "",
                        CreatedAt = log.CreatedAt
                    });
                    await csv.NextRecordAsync();
                }
            }

            ms.Position = 0;
            var objectKey = $"audit/cluster_id={clusterId}/year={yesterday:yyyy}/month={yesterday:MM}/day={yesterday:dd}/audit.zip";
            await _storage.UploadAsync(objectKey, ms, ct);
            AuditExportsTotal.Inc();

            _logger.LogInformation("Exported audit for cluster {ClusterId}, date {Date}, rows={Count}", clusterId, yesterday, logs.Count);
        }

        // Prune old rows
        var cutoff = DateTime.UtcNow.AddDays(-_retentionDays);
        var oldLogs = await db.AuditLogs
            .Where(a => a.CreatedAt < cutoff)
            .ToListAsync(ct);

        if (oldLogs.Count > 0)
        {
            foreach (var log in oldLogs)
                db.AuditLogs.Remove(log);
            await db.SaveChangesAsync(ct);
            _logger.LogInformation("Pruned {Count} audit rows older than {Days} days", oldLogs.Count, _retentionDays);
        }
    }

    private class AuditCsvRow
    {
        public Guid Id { get; set; }
        public Guid ClusterId { get; set; }
        public string ActorType { get; set; } = "";
        public string ActorId { get; set; } = "";
        public string Action { get; set; } = "";
        public string ResourceType { get; set; } = "";
        public string ResourceId { get; set; } = "";
        public string Metadata { get; set; } = "";
        public string Ip { get; set; } = "";
        public DateTime CreatedAt { get; set; }
    }
}
