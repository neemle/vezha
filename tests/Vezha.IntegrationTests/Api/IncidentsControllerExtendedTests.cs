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

public class IncidentsControllerExtendedTests : IClassFixture<VezhaWebApplicationFactory>
{
    private readonly VezhaWebApplicationFactory _factory;

    public IncidentsControllerExtendedTests(VezhaWebApplicationFactory factory)
    {
        _factory = factory;
    }

    private HttpClient CreateAuthClient(Guid? userId = null)
    {
        var id = userId ?? Guid.NewGuid();
        return _factory.CreateAuthenticatedClient(id, $"inc-ext-{id:N}@test.com");
    }

    /// <summary>
    /// Seeds a User (owner) -> Cluster -> Incident with a specific set of events.
    /// Returns the incident ID and a list of (eventId, eventType, message) tuples.
    /// </summary>
    private async Task<(Guid OwnerId, Guid ClusterId, Guid IncidentId, List<(Guid Id, string EventType, string Message)> Events)>
        SeedIncidentWithPopulatedEventsAsync()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();

        var ownerId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        var incidentId = Guid.NewGuid();
        var serverId = Guid.NewGuid();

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
            Email = $"inc-ext-owner-{ownerId:N}@test.com",
            PasswordHash = "not-a-real-hash",
            Name = $"IncExtOwner-{ownerId:N}",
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

        db.Servers.Add(new Server
        {
            Id = serverId,
            ClusterId = clusterId,
            Name = $"Server-{serverId:N}",
            Hostname = $"host-{serverId:N}",
            Os = "linux",
            IngestMode = IngestMode.Active,
            CreatedAt = DateTime.UtcNow
        });

        db.Incidents.Add(new Incident
        {
            Id = incidentId,
            ClusterId = clusterId,
            ServerId = serverId,
            Type = IncidentType.MetricAlert,
            Severity = AlertSeverity.Crit,
            IsGlobal = false,
            StartedAt = DateTime.UtcNow.AddMinutes(-60),
            EndedAt = null,
            MetadataJson = "{\"rule\":\"cpu_high\",\"threshold\":90}"
        });

        var events = new List<(Guid Id, string EventType, string Message)>();

        // Event 1: opened
        var event1Id = Guid.NewGuid();
        events.Add((event1Id, "opened", "Incident opened: CPU usage exceeded 90% threshold"));
        db.IncidentEvents.Add(new IncidentEvent
        {
            Id = event1Id,
            IncidentId = incidentId,
            EventType = "opened",
            Message = "Incident opened: CPU usage exceeded 90% threshold",
            CreatedAt = DateTime.UtcNow.AddMinutes(-60)
        });

        // Event 2: escalated
        var event2Id = Guid.NewGuid();
        events.Add((event2Id, "escalated", "Escalated to critical severity after 5 consecutive breaches"));
        db.IncidentEvents.Add(new IncidentEvent
        {
            Id = event2Id,
            IncidentId = incidentId,
            EventType = "escalated",
            Message = "Escalated to critical severity after 5 consecutive breaches",
            CreatedAt = DateTime.UtcNow.AddMinutes(-45)
        });

        // Event 3: notified
        var event3Id = Guid.NewGuid();
        events.Add((event3Id, "notified", "Notification sent to Telegram channel #ops-alerts"));
        db.IncidentEvents.Add(new IncidentEvent
        {
            Id = event3Id,
            IncidentId = incidentId,
            EventType = "notified",
            Message = "Notification sent to Telegram channel #ops-alerts",
            CreatedAt = DateTime.UtcNow.AddMinutes(-44)
        });

        // Event 4: comment
        var event4Id = Guid.NewGuid();
        events.Add((event4Id, "comment", "Investigating root cause - disk I/O may be the bottleneck"));
        db.IncidentEvents.Add(new IncidentEvent
        {
            Id = event4Id,
            IncidentId = incidentId,
            EventType = "comment",
            Message = "Investigating root cause - disk I/O may be the bottleneck",
            CreatedAt = DateTime.UtcNow.AddMinutes(-30)
        });

        await db.SaveChangesAsync();
        return (ownerId, clusterId, incidentId, events);
    }

    [Fact]
    public async Task GetEvents_PopulatedIncident_ReturnsEvents()
    {
        var (ownerId, _, incidentId, seededEvents) = await SeedIncidentWithPopulatedEventsAsync();
        var client = CreateAuthClient(ownerId);

        var response = await client.GetAsync($"/api/incidents/{incidentId}/events");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var events = await response.Content.ReadFromJsonAsync<List<IncidentEventResponse>>();
        Assert.NotNull(events);
        Assert.Equal(4, events.Count);

        // Events should be ordered by CreatedAt ascending
        for (int i = 1; i < events.Count; i++)
        {
            Assert.True(events[i].CreatedAt >= events[i - 1].CreatedAt,
                $"Event at index {i} (CreatedAt={events[i].CreatedAt}) should be >= event at index {i - 1} (CreatedAt={events[i - 1].CreatedAt})");
        }

        // Verify all seeded event IDs are present in the response
        foreach (var (eventId, _, _) in seededEvents)
        {
            Assert.Contains(events, e => e.Id == eventId);
        }

        // Verify the first event is "opened" (earliest)
        Assert.Equal("opened", events[0].EventType);
        Assert.Contains("CPU usage exceeded 90%", events[0].Message);

        // Verify the second event is "escalated"
        Assert.Equal("escalated", events[1].EventType);
        Assert.Contains("consecutive breaches", events[1].Message);

        // Verify the third event is "notified"
        Assert.Equal("notified", events[2].EventType);
        Assert.Contains("Telegram", events[2].Message);

        // Verify the fourth event is "comment"
        Assert.Equal("comment", events[3].EventType);
        Assert.Contains("disk I/O", events[3].Message);

        // Verify each event has a non-empty Id
        foreach (var evt in events)
        {
            Assert.NotEqual(Guid.Empty, evt.Id);
        }
    }
}
