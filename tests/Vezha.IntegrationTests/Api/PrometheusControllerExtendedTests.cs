using System.Net;
using System.Net.Http.Json;
using System.Globalization;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Vezha.BusinessApi.Dtos;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Vezha.Infrastructure.Data;
using Vezha.IntegrationTests.Fixtures;
using Xunit;

namespace Vezha.IntegrationTests.Api;

public class PrometheusControllerExtendedTests : IClassFixture<VezhaWebApplicationFactory>
{
    private readonly VezhaWebApplicationFactory _factory;

    public PrometheusControllerExtendedTests(VezhaWebApplicationFactory factory)
    {
        _factory = factory;
    }

    private HttpClient CreateAuthClient(Guid? userId = null)
    {
        var id = userId ?? Guid.NewGuid();
        return _factory.CreateAuthenticatedClient(id, $"prom-ext-{id:N}@test.com");
    }

    private static string FormatMetricValue(double value)
    {
        return value.ToString("G17", CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// Seeds a User (owner) with the given license level, a Cluster, and the specified number of Servers.
    /// Returns the userId and the list of server IDs.
    /// </summary>
    private async Task<(Guid UserId, List<Guid> ServerIds)> SeedUserWithServersAsync(
        LicenseLevel licenseLevel,
        int serverCount)
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();

        var userId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();

        var customerId = Guid.NewGuid();
        db.Customers.Add(new Customer
        {
            Id = customerId,
            Name = $"Customer-{customerId:N}",
            LicenseLevel = licenseLevel,
            LicenseExpiresAt = DateTime.UtcNow.AddYears(1),
            CreatedAt = DateTime.UtcNow
        });

        db.Users.Add(new User
        {
            Id = userId,
            Email = $"prom-ext-{userId:N}@test.com",
            PasswordHash = "not-a-real-hash",
            Name = $"PromExtUser-{userId:N}",
            CustomerId = customerId,
            CreatedAt = DateTime.UtcNow,
            UpdatedAt = DateTime.UtcNow
        });

        db.Clusters.Add(new Cluster
        {
            Id = clusterId,
            OwnerId = userId,
            Name = $"PromExtCluster-{clusterId:N}",
            OfflineThresholdSeconds = 60,
            CreatedAt = DateTime.UtcNow
        });

        var serverIds = new List<Guid>();
        for (var i = 0; i < serverCount; i++)
        {
            var serverId = Guid.NewGuid();
            serverIds.Add(serverId);
            db.Servers.Add(new Server
            {
                Id = serverId,
                ClusterId = clusterId,
                Name = $"prom-srv-{i}",
                Hostname = $"prom-host-{i}.example.com",
                Os = "Linux",
                IngestMode = IngestMode.Active,
                CreatedAt = DateTime.UtcNow
            });
        }

        await db.SaveChangesAsync();
        return (userId, serverIds);
    }

    [Fact]
    public async Task WithHostMetricsData_ReturnsMetrics()
    {
        var (userId, serverIds) = await SeedUserWithServersAsync(LicenseLevel.Level360, 2);

        // Configure the IMetricsReader mock to return host metrics for these servers
        var metricsReader = _factory.Services.GetRequiredService<IMetricsReader>();
        var mockReader = Mock.Get(metricsReader);

        var hostMetrics = new List<LatestHostMetric>
        {
            new(serverIds[0], "cpu.usage", 45.7, DateTime.UtcNow),
            new(serverIds[0], "memory.used_pct", 62.3, DateTime.UtcNow),
            new(serverIds[1], "cpu.usage", 12.1, DateTime.UtcNow),
            new(serverIds[1], "memory.used_pct", 88.9, DateTime.UtcNow)
        };

        mockReader
            .Setup(x => x.GetLatestHostMetricsAsync(
                It.Is<IEnumerable<Guid>>(ids => ids.Any(id => serverIds.Contains(id))),
                It.IsAny<DateTime>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(hostMetrics);

        var client = CreateAuthClient(userId);
        var response = await client.GetAsync($"/api/prometheus/user/{userId}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var contentType = response.Content.Headers.ContentType?.MediaType;
        Assert.Contains("text/plain", contentType);

        var body = await response.Content.ReadAsStringAsync();

        // Server info should be present
        Assert.Contains("vezha_server_info", body);
        Assert.Contains("prom-srv-0", body);
        Assert.Contains("prom-srv-1", body);

        // Host metrics should be present
        Assert.Contains("vezha_host_cpu_usage", body);
        Assert.Contains("vezha_host_memory_used_pct", body);

        // HELP and TYPE lines for host metrics
        Assert.Contains("# HELP vezha_host_cpu_usage", body);
        Assert.Contains("# TYPE vezha_host_cpu_usage gauge", body);
        Assert.Contains("# HELP vezha_host_memory_used_pct", body);
        Assert.Contains("# TYPE vezha_host_memory_used_pct gauge", body);

        // Actual values should appear
        Assert.Contains(FormatMetricValue(45.7), body);
        Assert.Contains(FormatMetricValue(62.3), body);
        Assert.Contains(FormatMetricValue(12.1), body);
        Assert.Contains(FormatMetricValue(88.9), body);

        // Server IDs should appear in the labels
        Assert.Contains(serverIds[0].ToString(), body);
        Assert.Contains(serverIds[1].ToString(), body);

        // Reset the mock to default (empty) to not affect other tests
        mockReader
            .Setup(x => x.GetLatestHostMetricsAsync(It.IsAny<IEnumerable<Guid>>(), It.IsAny<DateTime>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(Array.Empty<LatestHostMetric>());
    }

    [Fact]
    public async Task License720Plus_IncludesProcessMetrics()
    {
        var (userId, serverIds) = await SeedUserWithServersAsync(LicenseLevel.Level720, 1);

        var metricsReader = _factory.Services.GetRequiredService<IMetricsReader>();
        var mockReader = Mock.Get(metricsReader);

        var hostMetrics = new List<LatestHostMetric>
        {
            new(serverIds[0], "cpu.usage", 33.3, DateTime.UtcNow)
        };

        var processMetrics = new List<LatestProcessMetric>
        {
            new(serverIds[0], "pid", "12345", "proc.cpu", 5.5, DateTime.UtcNow),
            new(serverIds[0], "pid", "12345", "proc.mem_mb", 256.0, DateTime.UtcNow),
            new(serverIds[0], "pid", "67890", "proc.cpu", 2.1, DateTime.UtcNow)
        };

        mockReader
            .Setup(x => x.GetLatestHostMetricsAsync(
                It.Is<IEnumerable<Guid>>(ids => ids.Any(id => serverIds.Contains(id))),
                It.IsAny<DateTime>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(hostMetrics);

        mockReader
            .Setup(x => x.GetLatestProcessMetricsAsync(
                It.Is<IEnumerable<Guid>>(ids => ids.Any(id => serverIds.Contains(id))),
                It.IsAny<DateTime>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(processMetrics);

        var client = CreateAuthClient(userId);
        var response = await client.GetAsync($"/api/prometheus/user/{userId}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var body = await response.Content.ReadAsStringAsync();

        // Server info should be present
        Assert.Contains("vezha_server_info", body);
        Assert.Contains("prom-srv-0", body);

        // Host metrics should be present
        Assert.Contains("vezha_host_cpu_usage", body);
        Assert.Contains(FormatMetricValue(33.3), body);

        // Process metrics should be present (720+ license)
        Assert.Contains("vezha_process_proc_cpu", body);
        Assert.Contains("vezha_process_proc_mem_mb", body);

        // HELP and TYPE lines for process metrics
        Assert.Contains("# HELP vezha_process_proc_cpu", body);
        Assert.Contains("# TYPE vezha_process_proc_cpu gauge", body);
        Assert.Contains("# HELP vezha_process_proc_mem_mb", body);
        Assert.Contains("# TYPE vezha_process_proc_mem_mb gauge", body);

        // Process metric values
        Assert.Contains(FormatMetricValue(5.5), body);
        Assert.Contains(FormatMetricValue(256.0), body);
        Assert.Contains(FormatMetricValue(2.1), body);

        // Process metric labels should include group_kind and group_id
        Assert.Contains("group_kind=\"pid\"", body);
        Assert.Contains("group_id=\"12345\"", body);
        Assert.Contains("group_id=\"67890\"", body);

        // Reset mocks to default to not affect other tests
        mockReader
            .Setup(x => x.GetLatestHostMetricsAsync(It.IsAny<IEnumerable<Guid>>(), It.IsAny<DateTime>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(Array.Empty<LatestHostMetric>());
        mockReader
            .Setup(x => x.GetLatestProcessMetricsAsync(It.IsAny<IEnumerable<Guid>>(), It.IsAny<DateTime>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(Array.Empty<LatestProcessMetric>());
    }
}
