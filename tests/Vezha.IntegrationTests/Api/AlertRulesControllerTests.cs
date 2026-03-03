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

public class AlertRulesControllerTests : IClassFixture<VezhaWebApplicationFactory>
{
    private readonly VezhaWebApplicationFactory _factory;

    public AlertRulesControllerTests(VezhaWebApplicationFactory factory)
    {
        _factory = factory;
    }

    /// <summary>
    /// Seeds a User (owner), Cluster, and ClusterAccessGrant with the given role.
    /// Returns the authenticated HTTP client (whose JWT userId matches the grant)
    /// and the clusterId for use in alert rule operations.
    /// </summary>
    private async Task<(HttpClient Client, Guid UserId, Guid ClusterId)> SeedWithAccessAsync(
        ClusterRole role = ClusterRole.Manager)
    {
        var userId = Guid.NewGuid();
        var email = $"alert-test-{userId:N}@test.com";

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();

        var customerId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();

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
            Id = userId,
            Email = email,
            PasswordHash = "not-a-real-hash",
            Name = $"Test User {userId:N}",
            CustomerId = customerId,
            CreatedAt = DateTime.UtcNow,
            UpdatedAt = DateTime.UtcNow
        });

        db.Clusters.Add(new Cluster
        {
            Id = clusterId,
            OwnerId = userId,
            Name = $"Cluster-{clusterId:N}",
            OfflineThresholdSeconds = 60,
            CreatedAt = DateTime.UtcNow
        });

        db.ClusterAccessGrants.Add(new ClusterAccessGrant
        {
            Id = Guid.NewGuid(),
            ClusterId = clusterId,
            UserId = userId,
            Role = role,
            CreatedAt = DateTime.UtcNow
        });

        await db.SaveChangesAsync();

        var client = _factory.CreateAuthenticatedClient(userId, email);
        return (client, userId, clusterId);
    }

    private static CreateAlertRuleRequest MakeCreateRequest(Guid clusterId, string comparator = "Above")
    {
        return new CreateAlertRuleRequest(
            ClusterId: clusterId,
            MetricKey: $"cpu.usage.{Guid.NewGuid():N}",
            DimensionFilterJson: null,
            Comparator: comparator,
            WarnEnabled: true,
            WarnThreshold: 80.0,
            CritEnabled: true,
            CritThreshold: 95.0,
            CooldownSeconds: 300,
            ChannelsJson: null
        );
    }

    [Fact]
    public async Task Create_WithValidData_ReturnsCreated()
    {
        var (client, userId, clusterId) = await SeedWithAccessAsync();
        var request = MakeCreateRequest(clusterId);

        var response = await client.PostAsJsonAsync("/api/alert-rules", request);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);

        var rule = await response.Content.ReadFromJsonAsync<AlertRuleResponse>();
        Assert.NotNull(rule);
        Assert.NotEqual(Guid.Empty, rule.Id);
        Assert.Equal(userId, rule.UserId);
        Assert.Equal(clusterId, rule.ClusterId);
        Assert.Equal(request.MetricKey, rule.MetricKey);
        Assert.Equal("Above", rule.Comparator);
        Assert.True(rule.WarnEnabled);
        Assert.Equal(80.0, rule.WarnThreshold);
        Assert.True(rule.CritEnabled);
        Assert.Equal(95.0, rule.CritThreshold);
        Assert.Equal(300, rule.CooldownSeconds);
    }

    [Fact]
    public async Task GetByUser_ReturnsRules()
    {
        var (client, userId, clusterId) = await SeedWithAccessAsync();
        var request = MakeCreateRequest(clusterId);

        var createResponse = await client.PostAsJsonAsync("/api/alert-rules", request);
        Assert.Equal(HttpStatusCode.Created, createResponse.StatusCode);
        var created = await createResponse.Content.ReadFromJsonAsync<AlertRuleResponse>();
        Assert.NotNull(created);

        var response = await client.GetAsync("/api/alert-rules");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var rules = await response.Content.ReadFromJsonAsync<List<AlertRuleResponse>>();
        Assert.NotNull(rules);
        Assert.Contains(rules, r => r.Id == created.Id);

        var fetched = rules.First(r => r.Id == created.Id);
        Assert.Equal(userId, fetched.UserId);
        Assert.Equal(request.MetricKey, fetched.MetricKey);
    }

    [Fact]
    public async Task GetByCluster_ReturnsRules()
    {
        var (client, userId, clusterId) = await SeedWithAccessAsync();
        var request = MakeCreateRequest(clusterId);

        var createResponse = await client.PostAsJsonAsync("/api/alert-rules", request);
        Assert.Equal(HttpStatusCode.Created, createResponse.StatusCode);
        var created = await createResponse.Content.ReadFromJsonAsync<AlertRuleResponse>();
        Assert.NotNull(created);

        var response = await client.GetAsync($"/api/alert-rules/cluster/{clusterId}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var rules = await response.Content.ReadFromJsonAsync<List<AlertRuleResponse>>();
        Assert.NotNull(rules);
        Assert.Contains(rules, r => r.Id == created.Id);

        var fetched = rules.First(r => r.Id == created.Id);
        Assert.Equal(clusterId, fetched.ClusterId);
    }

    [Fact]
    public async Task Update_ChangesThreshold()
    {
        var (client, _, clusterId) = await SeedWithAccessAsync();
        var request = MakeCreateRequest(clusterId);

        var createResponse = await client.PostAsJsonAsync("/api/alert-rules", request);
        Assert.Equal(HttpStatusCode.Created, createResponse.StatusCode);
        var created = await createResponse.Content.ReadFromJsonAsync<AlertRuleResponse>();
        Assert.NotNull(created);

        var updateRequest = new UpdateAlertRuleRequest(
            MetricKey: null,
            DimensionFilterJson: null,
            Comparator: null,
            WarnEnabled: null,
            WarnThreshold: 90.0,
            CritEnabled: null,
            CritThreshold: 99.0,
            CooldownSeconds: 600,
            ChannelsJson: null
        );

        var updateResponse = await client.PutAsJsonAsync($"/api/alert-rules/{created.Id}", updateRequest);

        Assert.Equal(HttpStatusCode.OK, updateResponse.StatusCode);

        var updated = await updateResponse.Content.ReadFromJsonAsync<AlertRuleResponse>();
        Assert.NotNull(updated);
        Assert.Equal(created.Id, updated.Id);
        Assert.Equal(90.0, updated.WarnThreshold);
        Assert.Equal(99.0, updated.CritThreshold);
        Assert.Equal(600, updated.CooldownSeconds);
        // Unchanged fields should remain the same
        Assert.Equal(created.MetricKey, updated.MetricKey);
        Assert.Equal(created.Comparator, updated.Comparator);
    }

    [Fact]
    public async Task Delete_RemovesRule()
    {
        var (client, _, clusterId) = await SeedWithAccessAsync();
        var request = MakeCreateRequest(clusterId);

        var createResponse = await client.PostAsJsonAsync("/api/alert-rules", request);
        Assert.Equal(HttpStatusCode.Created, createResponse.StatusCode);
        var created = await createResponse.Content.ReadFromJsonAsync<AlertRuleResponse>();
        Assert.NotNull(created);

        var deleteResponse = await client.DeleteAsync($"/api/alert-rules/{created.Id}");
        Assert.Equal(HttpStatusCode.NoContent, deleteResponse.StatusCode);

        // Verify it is gone: delete again should return NotFound
        var deleteAgain = await client.DeleteAsync($"/api/alert-rules/{created.Id}");
        Assert.Equal(HttpStatusCode.NotFound, deleteAgain.StatusCode);
    }

    [Fact]
    public async Task Create_WithInvalidComparator_ReturnsBadRequest()
    {
        var (client, _, clusterId) = await SeedWithAccessAsync();
        var request = MakeCreateRequest(clusterId, comparator: "InvalidComparator");

        var response = await client.PostAsJsonAsync("/api/alert-rules", request);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }
}
