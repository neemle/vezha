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

public class ClustersControllerTests : IClassFixture<VezhaWebApplicationFactory>
{
    private readonly VezhaWebApplicationFactory _factory;

    public ClustersControllerTests(VezhaWebApplicationFactory factory)
    {
        _factory = factory;
    }

    private async Task<(HttpClient Client, Guid UserId, string Email)> CreateRegisteredAuthClientAsync()
    {
        var anonClient = _factory.CreateClient();
        var email = $"cluster-test-{Guid.NewGuid():N}@test.com";
        var registerRequest = new RegisterRequest(
            Email: email,
            Password: "TestPassword123!",
            Name: "Cluster Test User"
        );
        var registerResponse = await anonClient.PostAsJsonAsync("/api/auth/register", registerRequest);
        Assert.Equal(HttpStatusCode.OK, registerResponse.StatusCode);

        var tokenResponse = await registerResponse.Content.ReadFromJsonAsync<TokenResponse>();
        Assert.NotNull(tokenResponse);

        var handler = new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler();
        var jwtToken = handler.ReadJwtToken(tokenResponse.AccessToken);
        var userIdClaim = jwtToken.Claims.First(c =>
            c.Type == System.Security.Claims.ClaimTypes.NameIdentifier
            || c.Type == "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier");
        var userId = Guid.Parse(userIdClaim.Value);

        var client = _factory.CreateAuthenticatedClient(userId, email);
        return (client, userId, email);
    }

    [Fact]
    public async Task Create_WithValidData_ReturnsCreated()
    {
        var (client, userId, _) = await CreateRegisteredAuthClientAsync();

        var request = new CreateClusterRequest(
            Name: $"Cluster-{Guid.NewGuid():N}",
            OfflineThresholdSeconds: 120
        );

        var response = await client.PostAsJsonAsync("/api/clusters", request);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);

        var cluster = await response.Content.ReadFromJsonAsync<ClusterResponse>();
        Assert.NotNull(cluster);
        Assert.Equal(request.Name, cluster.Name);
        Assert.Equal(userId, cluster.OwnerId);
        Assert.Equal(120, cluster.OfflineThresholdSeconds);
        Assert.NotEqual(Guid.Empty, cluster.Id);
    }

    [Fact]
    public async Task Create_CreatorBecomesOwner()
    {
        var (client, _, _) = await CreateRegisteredAuthClientAsync();

        var request = new CreateClusterRequest(
            Name: $"OwnerCluster-{Guid.NewGuid():N}",
            OfflineThresholdSeconds: null
        );

        var createResponse = await client.PostAsJsonAsync("/api/clusters", request);
        Assert.Equal(HttpStatusCode.Created, createResponse.StatusCode);

        var created = await createResponse.Content.ReadFromJsonAsync<ClusterResponse>();
        Assert.NotNull(created);

        var getResponse = await client.GetAsync("/api/clusters");
        Assert.Equal(HttpStatusCode.OK, getResponse.StatusCode);

        var clusters = await getResponse.Content.ReadFromJsonAsync<List<ClusterResponse>>();
        Assert.NotNull(clusters);
        Assert.Contains(clusters, c => c.Id == created.Id);
    }

    [Fact]
    public async Task GetById_ReturnsCluster()
    {
        var (client, _, _) = await CreateRegisteredAuthClientAsync();

        var createRequest = new CreateClusterRequest(
            Name: $"GetCluster-{Guid.NewGuid():N}",
            OfflineThresholdSeconds: 90
        );

        var createResponse = await client.PostAsJsonAsync("/api/clusters", createRequest);
        Assert.Equal(HttpStatusCode.Created, createResponse.StatusCode);

        var created = await createResponse.Content.ReadFromJsonAsync<ClusterResponse>();
        Assert.NotNull(created);

        var getResponse = await client.GetAsync($"/api/clusters/{created.Id}");
        Assert.Equal(HttpStatusCode.OK, getResponse.StatusCode);

        var fetched = await getResponse.Content.ReadFromJsonAsync<ClusterResponse>();
        Assert.NotNull(fetched);
        Assert.Equal(created.Id, fetched.Id);
        Assert.Equal(created.Name, fetched.Name);
        Assert.Equal(90, fetched.OfflineThresholdSeconds);
    }

    [Fact]
    public async Task Update_ChangesName()
    {
        var (client, _, _) = await CreateRegisteredAuthClientAsync();

        var createRequest = new CreateClusterRequest(
            Name: $"BeforeUpdate-{Guid.NewGuid():N}",
            OfflineThresholdSeconds: null
        );

        var createResponse = await client.PostAsJsonAsync("/api/clusters", createRequest);
        Assert.Equal(HttpStatusCode.Created, createResponse.StatusCode);

        var created = await createResponse.Content.ReadFromJsonAsync<ClusterResponse>();
        Assert.NotNull(created);

        var newName = $"AfterUpdate-{Guid.NewGuid():N}";
        var updateRequest = new UpdateClusterRequest(
            Name: newName,
            OfflineThresholdSeconds: null,
            MetricWindowConfigJson: null,
            SelectedCharts: null
        );

        var updateResponse = await client.PutAsJsonAsync($"/api/clusters/{created.Id}", updateRequest);
        Assert.Equal(HttpStatusCode.OK, updateResponse.StatusCode);

        var updated = await updateResponse.Content.ReadFromJsonAsync<ClusterResponse>();
        Assert.NotNull(updated);
        Assert.Equal(newName, updated.Name);
    }

    [Fact]
    public async Task AddMember_ByEmail_ExistingUser_ReturnsOk()
    {
        var (client, _, _) = await CreateRegisteredAuthClientAsync();

        var createRequest = new CreateClusterRequest(
            Name: $"MemberCluster-{Guid.NewGuid():N}",
            OfflineThresholdSeconds: null
        );

        var createResponse = await client.PostAsJsonAsync("/api/clusters", createRequest);
        Assert.Equal(HttpStatusCode.Created, createResponse.StatusCode);

        var created = await createResponse.Content.ReadFromJsonAsync<ClusterResponse>();
        Assert.NotNull(created);

        var (_, _, memberEmail) = await CreateRegisteredAuthClientAsync();

        var addMemberRequest = new AddClusterMemberRequest(
            Email: memberEmail,
            Role: "Viewer"
        );

        var addResponse = await client.PostAsJsonAsync($"/api/clusters/{created.Id}/members", addMemberRequest);
        Assert.Equal(HttpStatusCode.OK, addResponse.StatusCode);
    }

    [Fact]
    public async Task AddMember_ByEmail_DuplicateReturnsConflict()
    {
        var (client, _, _) = await CreateRegisteredAuthClientAsync();

        var createRequest = new CreateClusterRequest(
            Name: $"DupMemberCluster-{Guid.NewGuid():N}",
            OfflineThresholdSeconds: null
        );

        var createResponse = await client.PostAsJsonAsync("/api/clusters", createRequest);
        Assert.Equal(HttpStatusCode.Created, createResponse.StatusCode);

        var created = await createResponse.Content.ReadFromJsonAsync<ClusterResponse>();
        Assert.NotNull(created);

        var (_, _, memberEmail) = await CreateRegisteredAuthClientAsync();

        var addMemberRequest = new AddClusterMemberRequest(
            Email: memberEmail,
            Role: "Viewer"
        );

        var firstAdd = await client.PostAsJsonAsync($"/api/clusters/{created.Id}/members", addMemberRequest);
        Assert.Equal(HttpStatusCode.OK, firstAdd.StatusCode);

        var secondAdd = await client.PostAsJsonAsync($"/api/clusters/{created.Id}/members", addMemberRequest);
        Assert.Equal(HttpStatusCode.Conflict, secondAdd.StatusCode);
    }

    [Fact]
    public async Task AddMember_ByEmail_NonExistingUser_CreatesInvitation()
    {
        var (client, _, _) = await CreateRegisteredAuthClientAsync();

        var createRequest = new CreateClusterRequest(
            Name: $"InviteCluster-{Guid.NewGuid():N}",
            OfflineThresholdSeconds: null
        );

        var createResponse = await client.PostAsJsonAsync("/api/clusters", createRequest);
        Assert.Equal(HttpStatusCode.Created, createResponse.StatusCode);

        var created = await createResponse.Content.ReadFromJsonAsync<ClusterResponse>();
        Assert.NotNull(created);

        var inviteEmail = $"future-user-{Guid.NewGuid():N}@test.com";
        var addMemberRequest = new AddClusterMemberRequest(
            Email: inviteEmail,
            Role: "Viewer"
        );

        var addResponse = await client.PostAsJsonAsync($"/api/clusters/{created.Id}/members", addMemberRequest);
        Assert.Equal(HttpStatusCode.OK, addResponse.StatusCode);

        // Verify invitation exists
        var invResponse = await client.GetAsync($"/api/clusters/{created.Id}/invitations");
        Assert.Equal(HttpStatusCode.OK, invResponse.StatusCode);
        var invitations = await invResponse.Content.ReadFromJsonAsync<List<ClusterInvitationResponse>>();
        Assert.NotNull(invitations);
        Assert.Contains(invitations, i => i.Email == inviteEmail);
    }

    [Fact]
    public async Task Update_NonMember_ReturnsForbidden()
    {
        var (ownerClient, _, _) = await CreateRegisteredAuthClientAsync();

        var createRequest = new CreateClusterRequest(
            Name: $"ForbidCluster-{Guid.NewGuid():N}",
            OfflineThresholdSeconds: null
        );

        var createResponse = await ownerClient.PostAsJsonAsync("/api/clusters", createRequest);
        Assert.Equal(HttpStatusCode.Created, createResponse.StatusCode);

        var created = await createResponse.Content.ReadFromJsonAsync<ClusterResponse>();
        Assert.NotNull(created);

        var (otherClient, _, _) = await CreateRegisteredAuthClientAsync();
        var updateRequest = new UpdateClusterRequest(
            Name: "Hacked",
            OfflineThresholdSeconds: null,
            MetricWindowConfigJson: null,
            SelectedCharts: null
        );

        var updateResponse = await otherClient.PutAsJsonAsync($"/api/clusters/{created.Id}", updateRequest);
        Assert.Equal(HttpStatusCode.Forbidden, updateResponse.StatusCode);
    }

    [Fact]
    public async Task GetById_NonMember_ReturnsForbidden()
    {
        var (ownerClient, _, _) = await CreateRegisteredAuthClientAsync();

        var createRequest = new CreateClusterRequest(
            Name: $"PrivateCluster-{Guid.NewGuid():N}",
            OfflineThresholdSeconds: null
        );

        var createResponse = await ownerClient.PostAsJsonAsync("/api/clusters", createRequest);
        Assert.Equal(HttpStatusCode.Created, createResponse.StatusCode);

        var created = await createResponse.Content.ReadFromJsonAsync<ClusterResponse>();
        Assert.NotNull(created);

        var (otherClient, _, _) = await CreateRegisteredAuthClientAsync();
        var getResponse = await otherClient.GetAsync($"/api/clusters/{created.Id}");
        Assert.Equal(HttpStatusCode.Forbidden, getResponse.StatusCode);
    }

    [Fact]
    public async Task RemoveMember_ReturnsNoContent()
    {
        var (client, _, _) = await CreateRegisteredAuthClientAsync();

        var createRequest = new CreateClusterRequest(
            Name: $"RemoveMemberCluster-{Guid.NewGuid():N}",
            OfflineThresholdSeconds: null
        );

        var createResponse = await client.PostAsJsonAsync("/api/clusters", createRequest);
        Assert.Equal(HttpStatusCode.Created, createResponse.StatusCode);

        var created = await createResponse.Content.ReadFromJsonAsync<ClusterResponse>();
        Assert.NotNull(created);

        var (_, memberId, memberEmail) = await CreateRegisteredAuthClientAsync();

        var addMemberRequest = new AddClusterMemberRequest(
            Email: memberEmail,
            Role: "Admin"
        );
        var addResponse = await client.PostAsJsonAsync($"/api/clusters/{created.Id}/members", addMemberRequest);
        Assert.Equal(HttpStatusCode.OK, addResponse.StatusCode);

        var removeResponse = await client.DeleteAsync($"/api/clusters/{created.Id}/members/{memberId}");
        Assert.Equal(HttpStatusCode.NoContent, removeResponse.StatusCode);
    }

    [Fact]
    public async Task Delete_OwnerCanDelete_ReturnsNoContent()
    {
        var (client, _, _) = await CreateRegisteredAuthClientAsync();

        var createRequest = new CreateClusterRequest(
            Name: $"ToDelete-{Guid.NewGuid():N}",
            OfflineThresholdSeconds: null
        );

        var createResponse = await client.PostAsJsonAsync("/api/clusters", createRequest);
        Assert.Equal(HttpStatusCode.Created, createResponse.StatusCode);

        var created = await createResponse.Content.ReadFromJsonAsync<ClusterResponse>();
        Assert.NotNull(created);

        var deleteResponse = await client.DeleteAsync($"/api/clusters/{created.Id}");
        Assert.Equal(HttpStatusCode.NoContent, deleteResponse.StatusCode);

        var getResponse = await client.GetAsync($"/api/clusters/{created.Id}");
        Assert.Equal(HttpStatusCode.Forbidden, getResponse.StatusCode);
    }

    [Fact]
    public async Task GetAll_WithSearch_FiltersClusters()
    {
        var (client, _, _) = await CreateRegisteredAuthClientAsync();

        await client.PostAsJsonAsync("/api/clusters", new CreateClusterRequest($"Alpha-{Guid.NewGuid():N}", null));
        await client.PostAsJsonAsync("/api/clusters", new CreateClusterRequest($"Beta-{Guid.NewGuid():N}", null));

        var response = await client.GetAsync("/api/clusters?search=Alpha");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var clusters = await response.Content.ReadFromJsonAsync<List<ClusterResponse>>();
        Assert.NotNull(clusters);
        Assert.All(clusters, c => Assert.Contains("Alpha", c.Name));
    }

    [Fact]
    public async Task GetMembers_ReturnsMemberList()
    {
        var (client, _, _) = await CreateRegisteredAuthClientAsync();

        var createResponse = await client.PostAsJsonAsync("/api/clusters", new CreateClusterRequest($"MembersCluster-{Guid.NewGuid():N}", null));
        Assert.Equal(HttpStatusCode.Created, createResponse.StatusCode);
        var created = await createResponse.Content.ReadFromJsonAsync<ClusterResponse>();
        Assert.NotNull(created);

        var response = await client.GetAsync($"/api/clusters/{created.Id}/members");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var members = await response.Content.ReadFromJsonAsync<List<ClusterMemberResponse>>();
        Assert.NotNull(members);
        Assert.Single(members); // owner only
    }
}
