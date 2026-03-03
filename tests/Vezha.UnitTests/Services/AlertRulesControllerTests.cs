using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Moq;
using Vezha.BusinessApi.Controllers;
using Vezha.BusinessApi.Dtos;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Xunit;

namespace Vezha.UnitTests.Services;

public class AlertRulesControllerTests
{
    private readonly AlertRulesController _controller;
    private readonly TestDbContext _db;
    private readonly Guid _userId = Guid.NewGuid();

    public AlertRulesControllerTests()
    {
        var options = new DbContextOptionsBuilder<TestDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        _db = new TestDbContext(options);
        _controller = new AlertRulesController(_db, Mock.Of<IAuditService>());
        SetUser(_userId);
    }

    private void SetUser(Guid userId)
    {
        var claims = new[] { new Claim(ClaimTypes.NameIdentifier, userId.ToString()) };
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
    public async Task GetMyRules_ReturnsEmptyList_WhenNoRules()
    {
        var result = await _controller.GetMyRules(CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var rules = Assert.IsType<List<AlertRuleResponse>>(okResult.Value);
        Assert.Empty(rules);
    }

    [Fact]
    public async Task GetMyRules_ReturnsOnlyUserRules()
    {
        var clusterId = Guid.NewGuid();
        _db.AlertRules.AddRange(
            new AlertRule
            {
                Id = Guid.NewGuid(), UserId = _userId, ClusterId = clusterId,
                MetricKey = "cpu.total_pct", Comparator = AlertComparator.Above,
                WarnEnabled = true, WarnThreshold = 80, CooldownSeconds = 300,
                CreatedAt = DateTime.UtcNow
            },
            new AlertRule
            {
                Id = Guid.NewGuid(), UserId = Guid.NewGuid(), ClusterId = clusterId,
                MetricKey = "mem.ram_used_mib", Comparator = AlertComparator.Above,
                WarnEnabled = true, WarnThreshold = 1000, CooldownSeconds = 300,
                CreatedAt = DateTime.UtcNow
            }
        );
        await _db.SaveChangesAsync();

        var result = await _controller.GetMyRules(CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var rules = Assert.IsType<List<AlertRuleResponse>>(okResult.Value);
        Assert.Single(rules);
        Assert.Equal("cpu.total_pct", rules[0].MetricKey);
    }

    [Fact]
    public async Task GetByCluster_AdminSeesAllClusterRules()
    {
        var clusterId = Guid.NewGuid();
        var otherUserId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Admin);
        _db.AlertRules.AddRange(
            new AlertRule
            {
                Id = Guid.NewGuid(), UserId = _userId, ClusterId = clusterId,
                MetricKey = "cpu.total_pct", Comparator = AlertComparator.Above,
                CooldownSeconds = 300, CreatedAt = DateTime.UtcNow
            },
            new AlertRule
            {
                Id = Guid.NewGuid(), UserId = otherUserId, ClusterId = clusterId,
                MetricKey = "mem.ram_used_mib", Comparator = AlertComparator.Below,
                CooldownSeconds = 300, CreatedAt = DateTime.UtcNow
            }
        );
        await _db.SaveChangesAsync();

        var result = await _controller.GetByCluster(clusterId, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var rules = Assert.IsType<List<AlertRuleResponse>>(okResult.Value);
        Assert.Equal(2, rules.Count);
    }

    [Fact]
    public async Task GetByCluster_ManagerSeesOnlyOwnRules()
    {
        var clusterId = Guid.NewGuid();
        var otherUserId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Manager);
        _db.AlertRules.AddRange(
            new AlertRule
            {
                Id = Guid.NewGuid(), UserId = _userId, ClusterId = clusterId,
                MetricKey = "cpu.total_pct", Comparator = AlertComparator.Above,
                CooldownSeconds = 300, CreatedAt = DateTime.UtcNow
            },
            new AlertRule
            {
                Id = Guid.NewGuid(), UserId = otherUserId, ClusterId = clusterId,
                MetricKey = "mem.ram_used_mib", Comparator = AlertComparator.Below,
                CooldownSeconds = 300, CreatedAt = DateTime.UtcNow
            }
        );
        await _db.SaveChangesAsync();

        var result = await _controller.GetByCluster(clusterId, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var rules = Assert.IsType<List<AlertRuleResponse>>(okResult.Value);
        Assert.Single(rules);
        Assert.Equal("cpu.total_pct", rules[0].MetricKey);
    }

    [Fact]
    public async Task Create_WithNoGrant_ReturnsForbid()
    {
        var request = new CreateAlertRuleRequest(
            Guid.NewGuid(), "cpu.total_pct", null, "Above",
            true, 80, false, null, null, null);

        var result = await _controller.Create(request, CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public async Task Create_WithViewerRole_ReturnsForbid()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);

        var request = new CreateAlertRuleRequest(
            clusterId, "cpu.total_pct", null, "Above",
            true, 80, false, null, null, null);

        var result = await _controller.Create(request, CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public async Task Create_WithInvalidComparator_ReturnsBadRequest()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Manager);

        var request = new CreateAlertRuleRequest(
            clusterId, "cpu.total_pct", null, "Invalid",
            true, 80, false, null, null, null);

        var result = await _controller.Create(request, CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result.Result);
    }

    [Fact]
    public async Task Create_WithManagerRole_ReturnsCreated()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Manager);

        var request = new CreateAlertRuleRequest(
            clusterId, "cpu.total_pct", "{\"core\":\"0\"}", "Above",
            true, 80, true, 95, 600, "{\"email\":true}");

        var result = await _controller.Create(request, CancellationToken.None);

        var createdResult = Assert.IsType<CreatedAtActionResult>(result.Result);
        var rule = Assert.IsType<AlertRuleResponse>(createdResult.Value);
        Assert.Equal("cpu.total_pct", rule.MetricKey);
        Assert.Equal("Above", rule.Comparator);
        Assert.True(rule.WarnEnabled);
        Assert.Equal(80, rule.WarnThreshold);
        Assert.True(rule.CritEnabled);
        Assert.Equal(95, rule.CritThreshold);
        Assert.Equal(600, rule.CooldownSeconds);
    }

    [Fact]
    public async Task Create_WithDefaultCooldown_Uses300()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Admin);

        var request = new CreateAlertRuleRequest(
            clusterId, "mem.ram_used_mib", null, "Below",
            true, 100, false, null, null, null);

        var result = await _controller.Create(request, CancellationToken.None);

        var createdResult = Assert.IsType<CreatedAtActionResult>(result.Result);
        var rule = Assert.IsType<AlertRuleResponse>(createdResult.Value);
        Assert.Equal(300, rule.CooldownSeconds);
    }

    [Fact]
    public async Task Create_ManagerCannotSetTargetUserId_ReturnsForbid()
    {
        var clusterId = Guid.NewGuid();
        var targetUserId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Manager);

        var request = new CreateAlertRuleRequest(
            clusterId, "cpu.total_pct", null, "Above",
            true, 80, false, null, null, null, targetUserId);

        var result = await _controller.Create(request, CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public async Task Create_AdminCanSetTargetUserId_ReturnsCreated()
    {
        var clusterId = Guid.NewGuid();
        var targetUserId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Admin);
        await SeedGrant(clusterId, targetUserId, ClusterRole.Viewer);

        var request = new CreateAlertRuleRequest(
            clusterId, "cpu.total_pct", null, "Above",
            true, 80, false, null, null, null, targetUserId);

        var result = await _controller.Create(request, CancellationToken.None);

        var createdResult = Assert.IsType<CreatedAtActionResult>(result.Result);
        var rule = Assert.IsType<AlertRuleResponse>(createdResult.Value);
        Assert.Equal(targetUserId, rule.TargetUserId);
    }

    [Fact]
    public async Task Create_TargetNotClusterMember_ReturnsBadRequest()
    {
        var clusterId = Guid.NewGuid();
        var nonMemberId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Admin);

        var request = new CreateAlertRuleRequest(
            clusterId, "cpu.total_pct", null, "Above",
            true, 80, false, null, null, null, nonMemberId);

        var result = await _controller.Create(request, CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result.Result);
    }

    [Fact]
    public async Task Update_ReturnsNotFound_WhenRuleNotExists()
    {
        var request = new UpdateAlertRuleRequest("mem.ram_used_mib", null, null, null, null, null, null, null, null);

        var result = await _controller.Update(Guid.NewGuid(), request, CancellationToken.None);

        Assert.IsType<NotFoundResult>(result.Result);
    }

    [Fact]
    public async Task Update_AdminCanModifyOtherUsersRule()
    {
        var clusterId = Guid.NewGuid();
        var otherUserId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Admin);

        var ruleId = Guid.NewGuid();
        _db.AlertRules.Add(new AlertRule
        {
            Id = ruleId, UserId = otherUserId, ClusterId = clusterId,
            MetricKey = "cpu.total_pct", Comparator = AlertComparator.Above,
            CooldownSeconds = 300, CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        var request = new UpdateAlertRuleRequest("mem.ram_used_mib", null, null, null, null, null, null, null, null);
        var result = await _controller.Update(ruleId, request, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var rule = Assert.IsType<AlertRuleResponse>(okResult.Value);
        Assert.Equal("mem.ram_used_mib", rule.MetricKey);
    }

    [Fact]
    public async Task Update_ManagerCannotModifyOtherUsersRule()
    {
        var clusterId = Guid.NewGuid();
        var otherUserId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Manager);

        var ruleId = Guid.NewGuid();
        _db.AlertRules.Add(new AlertRule
        {
            Id = ruleId, UserId = otherUserId, ClusterId = clusterId,
            MetricKey = "cpu.total_pct", Comparator = AlertComparator.Above,
            CooldownSeconds = 300, CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        var request = new UpdateAlertRuleRequest("mem.ram_used_mib", null, null, null, null, null, null, null, null);
        var result = await _controller.Update(ruleId, request, CancellationToken.None);

        Assert.IsType<NotFoundResult>(result.Result);
    }

    [Fact]
    public async Task Update_UpdatesFields()
    {
        var ruleId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Manager);
        _db.AlertRules.Add(new AlertRule
        {
            Id = ruleId, UserId = _userId, ClusterId = clusterId,
            MetricKey = "cpu.total_pct", Comparator = AlertComparator.Above,
            WarnEnabled = true, WarnThreshold = 80,
            CooldownSeconds = 300, CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        var request = new UpdateAlertRuleRequest(
            "mem.ram_used_mib", "{\"dim\":\"val\"}", "Below",
            false, null, true, 95.5, 600, "{\"telegram\":true}");

        var result = await _controller.Update(ruleId, request, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var rule = Assert.IsType<AlertRuleResponse>(okResult.Value);
        Assert.Equal("mem.ram_used_mib", rule.MetricKey);
        Assert.Equal("Below", rule.Comparator);
        Assert.False(rule.WarnEnabled);
        Assert.True(rule.CritEnabled);
        Assert.Equal(95.5, rule.CritThreshold);
        Assert.Equal(600, rule.CooldownSeconds);
    }

    [Fact]
    public async Task Delete_ReturnsNotFound_WhenRuleNotExists()
    {
        var result = await _controller.Delete(Guid.NewGuid(), CancellationToken.None);

        Assert.IsType<NotFoundResult>(result);
    }

    [Fact]
    public async Task Delete_RemovesOwnRule()
    {
        var ruleId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Manager);
        _db.AlertRules.Add(new AlertRule
        {
            Id = ruleId, UserId = _userId, ClusterId = clusterId,
            MetricKey = "cpu.total_pct", Comparator = AlertComparator.Above,
            CooldownSeconds = 300, CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        var result = await _controller.Delete(ruleId, CancellationToken.None);

        Assert.IsType<NoContentResult>(result);
        Assert.Null(await _db.AlertRules.FindAsync(ruleId));
    }

    [Fact]
    public async Task Delete_AdminCanDeleteOtherUsersRule()
    {
        var clusterId = Guid.NewGuid();
        var otherUserId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Admin);

        var ruleId = Guid.NewGuid();
        _db.AlertRules.Add(new AlertRule
        {
            Id = ruleId, UserId = otherUserId, ClusterId = clusterId,
            MetricKey = "cpu.total_pct", Comparator = AlertComparator.Above,
            CooldownSeconds = 300, CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        var result = await _controller.Delete(ruleId, CancellationToken.None);

        Assert.IsType<NoContentResult>(result);
    }

    [Fact]
    public async Task Delete_ManagerCannotDeleteOtherUsersRule()
    {
        var clusterId = Guid.NewGuid();
        var otherUserId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Manager);

        var ruleId = Guid.NewGuid();
        _db.AlertRules.Add(new AlertRule
        {
            Id = ruleId, UserId = otherUserId, ClusterId = clusterId,
            MetricKey = "cpu.total_pct", Comparator = AlertComparator.Above,
            CooldownSeconds = 300, CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        var result = await _controller.Delete(ruleId, CancellationToken.None);

        Assert.IsType<NotFoundResult>(result);
    }
}
