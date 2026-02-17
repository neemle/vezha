using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Moq;
using Vezha.AuditExport.Services;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Vezha.Infrastructure.Data;
using Vezha.UnitTests.Helpers;
using Xunit;

namespace Vezha.UnitTests.Services;

public class AuditExportJobTests
{
    private readonly BusinessDbContext _db;
    private readonly Mock<IAuditExportStorage> _mockStorage;
    private readonly AuditExportJob _job;
    private readonly int _retentionDays = 30;

    public AuditExportJobTests()
    {
        var (scopeFactory, db) = TestDbContextHelper.CreateScopeFactory();
        _db = db;
        _mockStorage = new Mock<IAuditExportStorage>();

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["AUDIT_DB_RETENTION_DAYS"] = _retentionDays.ToString()
            })
            .Build();

        _job = new AuditExportJob(
            scopeFactory.Object,
            _mockStorage.Object,
            config,
            Mock.Of<ILogger<AuditExportJob>>());
    }

    private async Task SeedAuditLogs(Guid clusterId, DateTime date, int count)
    {
        for (int i = 0; i < count; i++)
        {
            _db.AuditLogs.Add(new AuditLog
            {
                Id = Guid.NewGuid(),
                ClusterId = clusterId,
                ActorType = ActorType.User,
                ActorId = "user-1",
                Action = AuditAction.ConfigChange,
                ResourceType = "server",
                ResourceId = Guid.NewGuid().ToString(),
                MetadataJson = "{}",
                Ip = "192.168.1.1",
                CreatedAt = date.AddHours(i)
            });
        }
        await _db.SaveChangesAsync();
    }

    [Fact]
    public async Task ExportPreviousDay_ExportsPerCluster()
    {
        var yesterday = DateTime.UtcNow.Date.AddDays(-1);
        var cluster1Id = Guid.NewGuid();
        var cluster2Id = Guid.NewGuid();

        await SeedAuditLogs(cluster1Id, yesterday, 3);
        await SeedAuditLogs(cluster2Id, yesterday, 2);

        await _job.ExportPreviousDayAsync(CancellationToken.None);

        // Verify storage was called once per cluster
        _mockStorage.Verify(
            s => s.UploadAsync(
                It.Is<string>(key => key.Contains(cluster1Id.ToString())),
                It.IsAny<Stream>(),
                It.IsAny<CancellationToken>()),
            Times.Once);

        _mockStorage.Verify(
            s => s.UploadAsync(
                It.Is<string>(key => key.Contains(cluster2Id.ToString())),
                It.IsAny<Stream>(),
                It.IsAny<CancellationToken>()),
            Times.Once);

        // Verify the object key format
        _mockStorage.Verify(
            s => s.UploadAsync(
                It.Is<string>(key =>
                    key.StartsWith("audit/cluster_id=") &&
                    key.Contains("/year=") &&
                    key.Contains("/month=") &&
                    key.Contains("/day=") &&
                    key.EndsWith("/audit.zip")),
                It.IsAny<Stream>(),
                It.IsAny<CancellationToken>()),
            Times.Exactly(2));
    }

    [Fact]
    public async Task ExportPreviousDay_PrunesOldRows()
    {
        var yesterday = DateTime.UtcNow.Date.AddDays(-1);
        var clusterId = Guid.NewGuid();

        // Seed yesterday's logs (should be exported but not pruned)
        await SeedAuditLogs(clusterId, yesterday, 2);

        // Seed old logs beyond retention period (should be pruned)
        var oldDate = DateTime.UtcNow.AddDays(-(_retentionDays + 5));
        for (int i = 0; i < 3; i++)
        {
            _db.AuditLogs.Add(new AuditLog
            {
                Id = Guid.NewGuid(),
                ClusterId = clusterId,
                ActorType = ActorType.System,
                ActorId = "system",
                Action = AuditAction.IncidentStart,
                ResourceType = "incident",
                ResourceId = Guid.NewGuid().ToString(),
                CreatedAt = oldDate.AddHours(i)
            });
        }
        await _db.SaveChangesAsync();

        // Before export: 5 total logs (2 yesterday + 3 old)
        Assert.Equal(5, _db.AuditLogs.Count());

        await _job.ExportPreviousDayAsync(CancellationToken.None);

        // After export: old logs should be pruned, yesterday's should remain
        var remainingLogs = _db.AuditLogs.ToList();
        Assert.Equal(2, remainingLogs.Count);
        Assert.All(remainingLogs, log =>
            Assert.True(log.CreatedAt >= DateTime.UtcNow.AddDays(-_retentionDays)));
    }

    [Fact]
    public async Task ExportPreviousDay_EmptyAudit_Handled()
    {
        // No audit logs at all
        await _job.ExportPreviousDayAsync(CancellationToken.None);

        // Should not call storage upload when there are no logs
        _mockStorage.Verify(
            s => s.UploadAsync(
                It.IsAny<string>(),
                It.IsAny<Stream>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        // No exceptions should be thrown
        Assert.Empty(_db.AuditLogs.ToList());
    }
}
