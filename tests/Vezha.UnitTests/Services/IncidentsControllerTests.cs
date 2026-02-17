using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Vezha.BusinessApi.Controllers;
using Vezha.BusinessApi.Dtos;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Xunit;

namespace Vezha.UnitTests.Services;

public class IncidentsControllerTests
{
    private readonly IncidentsController _controller;
    private readonly TestDbContext _db;
    private readonly Guid _userId = Guid.NewGuid();

    public IncidentsControllerTests()
    {
        var options = new DbContextOptionsBuilder<TestDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        _db = new TestDbContext(options);
        _controller = new IncidentsController(_db);
        SetUser(_userId);
    }

    private void SetUser(Guid userId, bool isPlatformAdmin = false)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, userId.ToString()),
            new("is_platform_admin", isPlatformAdmin ? "true" : "false")
        };
        var identity = new ClaimsIdentity(claims, "Test");
        _controller.ControllerContext = new ControllerContext
        {
            HttpContext = new DefaultHttpContext { User = new ClaimsPrincipal(identity) }
        };
    }

    private async Task SeedGrant(Guid clusterId, Guid userId, ClusterRole role)
    {
        _db.ClusterAccessGrants.Add(new ClusterAccessGrant
        {
            Id = Guid.NewGuid(), ClusterId = clusterId, UserId = userId,
            Role = role, CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();
    }

    [Fact]
    public async Task GetByCluster_ReturnsEmptyList_WhenMember()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);

        var result = await _controller.GetByCluster(clusterId, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var incidents = Assert.IsType<List<IncidentResponse>>(okResult.Value);
        Assert.Empty(incidents);
    }

    [Fact]
    public async Task GetByCluster_WithNoGrant_ReturnsForbid()
    {
        var result = await _controller.GetByCluster(Guid.NewGuid(), CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public async Task GetByCluster_ReturnsFilteredIncidents()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);
        _db.Incidents.AddRange(
            new Incident
            {
                Id = Guid.NewGuid(), ClusterId = clusterId,
                Type = IncidentType.ServerOffline, Severity = AlertSeverity.Crit,
                IsGlobal = true, StartedAt = DateTime.UtcNow
            },
            new Incident
            {
                Id = Guid.NewGuid(), ClusterId = clusterId,
                Type = IncidentType.MetricAlert, Severity = AlertSeverity.Warn,
                IsGlobal = false, StartedAt = DateTime.UtcNow.AddMinutes(-10)
            },
            new Incident
            {
                Id = Guid.NewGuid(), ClusterId = Guid.NewGuid(),
                Type = IncidentType.RemovableStorageChange, Severity = AlertSeverity.Warn,
                IsGlobal = true, StartedAt = DateTime.UtcNow
            }
        );
        await _db.SaveChangesAsync();

        var result = await _controller.GetByCluster(clusterId, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var incidents = Assert.IsType<List<IncidentResponse>>(okResult.Value);
        Assert.Equal(2, incidents.Count);
    }

    [Fact]
    public async Task GetByCluster_ReturnsOrderedByStartedAtDesc()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);
        var older = DateTime.UtcNow.AddMinutes(-30);
        var newer = DateTime.UtcNow;
        _db.Incidents.AddRange(
            new Incident
            {
                Id = Guid.NewGuid(), ClusterId = clusterId,
                Type = IncidentType.ServerOffline, Severity = AlertSeverity.Crit,
                IsGlobal = true, StartedAt = older
            },
            new Incident
            {
                Id = Guid.NewGuid(), ClusterId = clusterId,
                Type = IncidentType.MetricAlert, Severity = AlertSeverity.Warn,
                IsGlobal = false, StartedAt = newer
            }
        );
        await _db.SaveChangesAsync();

        var result = await _controller.GetByCluster(clusterId, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var incidents = Assert.IsType<List<IncidentResponse>>(okResult.Value);
        Assert.True(incidents[0].StartedAt >= incidents[1].StartedAt);
    }

    [Fact]
    public async Task GetById_ReturnsNotFound_WhenNotExists()
    {
        var result = await _controller.GetById(Guid.NewGuid(), CancellationToken.None);

        Assert.IsType<NotFoundResult>(result.Result);
    }

    [Fact]
    public async Task GetById_ReturnsIncident_WhenExists()
    {
        var id = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);
        _db.Incidents.Add(new Incident
        {
            Id = id, ClusterId = clusterId,
            Type = IncidentType.ServerOffline, Severity = AlertSeverity.Crit,
            IsGlobal = true, StartedAt = DateTime.UtcNow,
            MetadataJson = "{\"key\":\"val\"}"
        });
        await _db.SaveChangesAsync();

        var result = await _controller.GetById(id, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var incident = Assert.IsType<IncidentResponse>(okResult.Value);
        Assert.Equal(id, incident.Id);
        Assert.Equal("ServerOffline", incident.Type);
        Assert.Equal("Crit", incident.Severity);
        Assert.True(incident.IsGlobal);
        Assert.NotNull(incident.MetadataJson);
    }

    [Fact]
    public async Task GetEvents_ReturnsNotFound_WhenIncidentNotExists()
    {
        var result = await _controller.GetEvents(Guid.NewGuid(), CancellationToken.None);

        Assert.IsType<NotFoundResult>(result.Result);
    }

    [Fact]
    public async Task GetEvents_ReturnsEmptyList_WhenNoEvents()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);
        var incidentId = Guid.NewGuid();
        _db.Incidents.Add(new Incident
        {
            Id = incidentId, ClusterId = clusterId,
            Type = IncidentType.MetricAlert, Severity = AlertSeverity.Warn,
            IsGlobal = false, StartedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        var result = await _controller.GetEvents(incidentId, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var events = Assert.IsType<List<IncidentEventResponse>>(okResult.Value);
        Assert.Empty(events);
    }

    [Fact]
    public async Task GetEvents_ReturnsOrderedEvents()
    {
        var incidentId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);
        var earlier = DateTime.UtcNow.AddMinutes(-5);
        var later = DateTime.UtcNow;

        _db.Incidents.Add(new Incident
        {
            Id = incidentId, ClusterId = clusterId,
            Type = IncidentType.MetricAlert, Severity = AlertSeverity.Warn,
            IsGlobal = false, StartedAt = earlier
        });
        _db.IncidentEvents.AddRange(
            new IncidentEvent
            {
                Id = Guid.NewGuid(), IncidentId = incidentId,
                EventType = "triggered", Message = "CPU above 90%",
                CreatedAt = later
            },
            new IncidentEvent
            {
                Id = Guid.NewGuid(), IncidentId = incidentId,
                EventType = "acknowledged", Message = "Ack by user",
                CreatedAt = earlier
            }
        );
        await _db.SaveChangesAsync();

        var result = await _controller.GetEvents(incidentId, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var events = Assert.IsType<List<IncidentEventResponse>>(okResult.Value);
        Assert.Equal(2, events.Count);
        Assert.True(events[0].CreatedAt <= events[1].CreatedAt);
    }

    [Fact]
    public async Task GetById_WithNoGrant_ReturnsForbid()
    {
        var clusterId = Guid.NewGuid();
        var incidentId = Guid.NewGuid();
        _db.Incidents.Add(new Incident
        {
            Id = incidentId, ClusterId = clusterId,
            Type = IncidentType.ServerOffline, Severity = AlertSeverity.Crit,
            IsGlobal = true, StartedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        var result = await _controller.GetById(incidentId, CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public async Task GetEvents_WithNoGrant_ReturnsForbid()
    {
        var clusterId = Guid.NewGuid();
        var incidentId = Guid.NewGuid();
        _db.Incidents.Add(new Incident
        {
            Id = incidentId, ClusterId = clusterId,
            Type = IncidentType.ServerOffline, Severity = AlertSeverity.Crit,
            IsGlobal = true, StartedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        var result = await _controller.GetEvents(incidentId, CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }
}
