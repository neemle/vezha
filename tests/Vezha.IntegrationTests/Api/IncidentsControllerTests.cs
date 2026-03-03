using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.DependencyInjection;
using Vezha.BusinessApi.Dtos;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Infrastructure.Data;
using Vezha.IntegrationTests.Fixtures;
using Xunit;

namespace Vezha.IntegrationTests.Api;

public class IncidentsControllerTests : IClassFixture<VezhaWebApplicationFactory>
{
    private readonly VezhaWebApplicationFactory _factory;

    public IncidentsControllerTests(VezhaWebApplicationFactory factory)
    {
        _factory = factory;
    }

    private HttpClient CreateAuthClient(Guid? userId = null)
    {
        var id = userId ?? Guid.NewGuid();
        return _factory.CreateAuthenticatedClient(id, $"inc-test-{id:N}@test.com");
    }

    /// <summary>
    /// Seeds a User (owner) -> Cluster -> Incident chain. Returns clusterId and incidentId.
    /// </summary>
    private async Task<(Guid OwnerId, Guid ClusterId, Guid IncidentId)> SeedIncidentAsync(
        IncidentType type = IncidentType.ServerOffline,
        AlertSeverity severity = AlertSeverity.Warn)
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();

        var ownerId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        var incidentId = Guid.NewGuid();

        var customerId = Guid.NewGuid();

        db.Customers.Add(new Customer
        {
            Id = customerId,
            Name = $"Customer-{customerId:N}",
            LicenseLevel = LicenseLevel.Total,
            LicenseExpiresAt = DateTime.UtcNow.AddYears(1),
            CreatedAt = DateTime.UtcNow
        });

        db.Users.Add(new User
        {
            Id = ownerId,
            Email = $"inc-owner-{ownerId:N}@test.com",
            PasswordHash = "not-a-real-hash",
            Name = $"IncOwner-{ownerId:N}",
            CustomerId = customerId,
            CreatedAt = DateTime.UtcNow,
            UpdatedAt = DateTime.UtcNow
        });

        db.Clusters.Add(new Cluster
        {
            Id = clusterId,
            OwnerId = ownerId,
            Name = $"Cluster-{clusterId:N}",
            OfflineThresholdSeconds = 60,
            CreatedAt = DateTime.UtcNow
        });

        db.Incidents.Add(new Incident
        {
            Id = incidentId,
            ClusterId = clusterId,
            ServerId = null,
            Type = type,
            Severity = severity,
            IsGlobal = true,
            StartedAt = DateTime.UtcNow.AddMinutes(-30),
            EndedAt = null,
            MetadataJson = "{\"reason\":\"test\"}"
        });

        await db.SaveChangesAsync();
        return (ownerId, clusterId, incidentId);
    }

    /// <summary>
    /// Seeds an incident with associated events. Returns incidentId.
    /// </summary>
    private async Task<(Guid OwnerId, Guid ClusterId, Guid IncidentId, List<Guid> EventIds)> SeedIncidentWithEventsAsync(int eventCount = 3)
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();

        var ownerId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        var incidentId = Guid.NewGuid();

        var customerId = Guid.NewGuid();

        db.Customers.Add(new Customer
        {
            Id = customerId,
            Name = $"Customer-{customerId:N}",
            LicenseLevel = LicenseLevel.Total,
            LicenseExpiresAt = DateTime.UtcNow.AddYears(1),
            CreatedAt = DateTime.UtcNow
        });

        db.Users.Add(new User
        {
            Id = ownerId,
            Email = $"inc-owner-{ownerId:N}@test.com",
            PasswordHash = "not-a-real-hash",
            Name = $"IncOwner-{ownerId:N}",
            CustomerId = customerId,
            CreatedAt = DateTime.UtcNow,
            UpdatedAt = DateTime.UtcNow
        });

        db.Clusters.Add(new Cluster
        {
            Id = clusterId,
            OwnerId = ownerId,
            Name = $"Cluster-{clusterId:N}",
            OfflineThresholdSeconds = 60,
            CreatedAt = DateTime.UtcNow
        });

        db.Incidents.Add(new Incident
        {
            Id = incidentId,
            ClusterId = clusterId,
            Type = IncidentType.MetricAlert,
            Severity = AlertSeverity.Crit,
            IsGlobal = false,
            StartedAt = DateTime.UtcNow.AddMinutes(-15),
            MetadataJson = null
        });

        var eventIds = new List<Guid>();
        for (int i = 0; i < eventCount; i++)
        {
            var eventId = Guid.NewGuid();
            eventIds.Add(eventId);
            db.IncidentEvents.Add(new IncidentEvent
            {
                Id = eventId,
                IncidentId = incidentId,
                EventType = i == 0 ? "opened" : "escalated",
                Message = $"Event message {i}",
                CreatedAt = DateTime.UtcNow.AddMinutes(-15 + i)
            });
        }

        await db.SaveChangesAsync();
        return (ownerId, clusterId, incidentId, eventIds);
    }

    /// <summary>
    /// Seeds only a User (owner) -> Cluster (no incidents). Returns clusterId.
    /// </summary>
    private async Task<(Guid OwnerId, Guid ClusterId)> SeedEmptyClusterAsync()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();

        var ownerId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();

        var customerId = Guid.NewGuid();

        db.Customers.Add(new Customer
        {
            Id = customerId,
            Name = $"Customer-{customerId:N}",
            LicenseLevel = LicenseLevel.Total,
            LicenseExpiresAt = DateTime.UtcNow.AddYears(1),
            CreatedAt = DateTime.UtcNow
        });

        db.Users.Add(new User
        {
            Id = ownerId,
            Email = $"inc-owner-{ownerId:N}@test.com",
            PasswordHash = "not-a-real-hash",
            Name = $"IncOwner-{ownerId:N}",
            CustomerId = customerId,
            CreatedAt = DateTime.UtcNow,
            UpdatedAt = DateTime.UtcNow
        });

        db.Clusters.Add(new Cluster
        {
            Id = clusterId,
            OwnerId = ownerId,
            Name = $"Cluster-{clusterId:N}",
            OfflineThresholdSeconds = 60,
            CreatedAt = DateTime.UtcNow
        });

        await db.SaveChangesAsync();
        return (ownerId, clusterId);
    }

    [Fact]
    public async Task ListByCluster_ReturnsIncidents()
    {
        var (ownerId, clusterId, incidentId) = await SeedIncidentAsync();
        var client = CreateAuthClient(ownerId);

        var response = await client.GetAsync($"/api/incidents/cluster/{clusterId}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var incidents = await response.Content.ReadFromJsonAsync<List<IncidentResponse>>();
        Assert.NotNull(incidents);
        Assert.Contains(incidents, i => i.Id == incidentId);

        var incident = incidents.First(i => i.Id == incidentId);
        Assert.Equal(clusterId, incident.ClusterId);
        Assert.Equal("ServerOffline", incident.Type);
        Assert.Equal("Warn", incident.Severity);
        Assert.True(incident.IsGlobal);
        Assert.Null(incident.EndedAt);
        Assert.NotNull(incident.MetadataJson);
    }

    [Fact]
    public async Task GetById_ReturnsIncident()
    {
        var (ownerId, clusterId, incidentId) = await SeedIncidentAsync(
            type: IncidentType.MetricAlert,
            severity: AlertSeverity.Crit);
        var client = CreateAuthClient(ownerId);

        var response = await client.GetAsync($"/api/incidents/{incidentId}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var incident = await response.Content.ReadFromJsonAsync<IncidentResponse>();
        Assert.NotNull(incident);
        Assert.Equal(incidentId, incident.Id);
        Assert.Equal(clusterId, incident.ClusterId);
        Assert.Equal("MetricAlert", incident.Type);
        Assert.Equal("Crit", incident.Severity);
    }

    [Fact]
    public async Task GetEvents_ReturnsEventsList()
    {
        var (ownerId, _, incidentId, eventIds) = await SeedIncidentWithEventsAsync(3);
        var client = CreateAuthClient(ownerId);

        var response = await client.GetAsync($"/api/incidents/{incidentId}/events");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var events = await response.Content.ReadFromJsonAsync<List<IncidentEventResponse>>();
        Assert.NotNull(events);
        Assert.Equal(3, events.Count);

        // Events should be ordered by CreatedAt ascending
        for (int i = 1; i < events.Count; i++)
        {
            Assert.True(events[i].CreatedAt >= events[i - 1].CreatedAt);
        }

        // Verify the first event is "opened"
        Assert.Equal("opened", events[0].EventType);

        // All seeded event IDs should be present
        foreach (var eventId in eventIds)
        {
            Assert.Contains(events, e => e.Id == eventId);
        }
    }

    [Fact]
    public async Task ListByCluster_ReturnsEmptyList_WhenNoIncidents()
    {
        var (ownerId, clusterId) = await SeedEmptyClusterAsync();
        var client = CreateAuthClient(ownerId);

        var response = await client.GetAsync($"/api/incidents/cluster/{clusterId}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var incidents = await response.Content.ReadFromJsonAsync<List<IncidentResponse>>();
        Assert.NotNull(incidents);
        Assert.Empty(incidents);
    }
}
