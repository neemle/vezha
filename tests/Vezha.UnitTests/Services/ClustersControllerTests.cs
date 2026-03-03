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

public class ClustersControllerTests
{
    private readonly ClustersController _controller;
    private readonly TestDbContext _db;
    private readonly Guid _userId = Guid.NewGuid();

    public ClustersControllerTests()
    {
        var options = new DbContextOptionsBuilder<TestDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        _db = new TestDbContext(options);
        _controller = new ClustersController(_db, Mock.Of<IAuditService>(), Mock.Of<IAlertWindowService>());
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

    private async Task<User> SeedUser(string? email = null)
    {
        var customer = new Customer
        {
            Id = Guid.NewGuid(),
            Name = "Test Customer",
            LicenseLevel = LicenseLevel.Level360,
            CreatedAt = DateTime.UtcNow
        };
        _db.Customers.Add(customer);

        var user = new User
        {
            Id = Guid.NewGuid(), Name = "Test User", Email = email ?? $"user-{Guid.NewGuid():N}@test.com",
            PasswordHash = "not-a-real-hash",
            CustomerId = customer.Id, CreatedAt = DateTime.UtcNow
        };
        _db.Users.Add(user);
        await _db.SaveChangesAsync();
        return user;
    }

    [Fact]
    public async Task GetAll_ReturnsEmptyList_WhenNoGrants()
    {
        var result = await _controller.GetAll(null, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var clusters = Assert.IsType<List<ClusterResponse>>(okResult.Value);
        Assert.Empty(clusters);
    }

    [Fact]
    public async Task GetAll_ReturnsOnlyUserClusters()
    {
        var owner = await SeedUser();
        var cluster1 = new Cluster { Id = Guid.NewGuid(), OwnerId = owner.Id, Name = "MyCluster", CreatedAt = DateTime.UtcNow };
        var cluster2 = new Cluster { Id = Guid.NewGuid(), OwnerId = owner.Id, Name = "OtherCluster", CreatedAt = DateTime.UtcNow };
        _db.Clusters.AddRange(cluster1, cluster2);
        _db.ClusterAccessGrants.Add(new ClusterAccessGrant
        {
            Id = Guid.NewGuid(), ClusterId = cluster1.Id, UserId = _userId,
            Role = ClusterRole.Owner, CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        var result = await _controller.GetAll(null, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var clusters = Assert.IsType<List<ClusterResponse>>(okResult.Value);
        Assert.Single(clusters);
        Assert.Equal("MyCluster", clusters[0].Name);
    }

    [Fact]
    public async Task GetAll_WithSearch_FiltersResults()
    {
        var owner = await SeedUser();
        var cluster1 = new Cluster { Id = Guid.NewGuid(), OwnerId = owner.Id, Name = "Production", CreatedAt = DateTime.UtcNow };
        var cluster2 = new Cluster { Id = Guid.NewGuid(), OwnerId = owner.Id, Name = "Staging", CreatedAt = DateTime.UtcNow };
        _db.Clusters.AddRange(cluster1, cluster2);
        await SeedGrant(cluster1.Id, _userId, ClusterRole.Owner);
        await SeedGrant(cluster2.Id, _userId, ClusterRole.Owner);

        var result = await _controller.GetAll("Prod", CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var clusters = Assert.IsType<List<ClusterResponse>>(okResult.Value);
        Assert.Single(clusters);
        Assert.Equal("Production", clusters[0].Name);
    }

    [Fact]
    public async Task GetById_ReturnsForbid_WhenNotExistsAndNoGrant()
    {
        var result = await _controller.GetById(Guid.NewGuid(), CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public async Task GetById_ReturnsCluster_WhenExists()
    {
        var owner = await SeedUser();
        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = owner.Id, Name = "Prod",
            OfflineThresholdSeconds = 120, CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);
        await _db.SaveChangesAsync();
        await SeedGrant(cluster.Id, _userId, ClusterRole.Viewer);

        var result = await _controller.GetById(cluster.Id, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<ClusterResponse>(okResult.Value);
        Assert.Equal("Prod", response.Name);
        Assert.Equal(120, response.OfflineThresholdSeconds);
    }

    [Fact]
    public async Task GetById_WithNoGrant_ReturnsForbid()
    {
        var owner = await SeedUser();
        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = owner.Id, Name = "Prod",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);
        await _db.SaveChangesAsync();

        var result = await _controller.GetById(cluster.Id, CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public async Task Create_WithValidData_ReturnsCreatedAndAddsOwnerGrant()
    {
        var request = new CreateClusterRequest("Production", 90);

        var result = await _controller.Create(request, CancellationToken.None);

        var createdResult = Assert.IsType<CreatedAtActionResult>(result.Result);
        var response = Assert.IsType<ClusterResponse>(createdResult.Value);
        Assert.Equal("Production", response.Name);
        Assert.Equal(90, response.OfflineThresholdSeconds);
        Assert.Equal(_userId, response.OwnerId);

        var grant = await _db.ClusterAccessGrants
            .FirstOrDefaultAsync(g => g.ClusterId == response.Id && g.UserId == _userId);
        Assert.NotNull(grant);
        Assert.Equal(ClusterRole.Owner, grant.Role);
    }

    [Fact]
    public async Task Create_WithDefaultThreshold_Uses60()
    {
        var request = new CreateClusterRequest("Dev", null);

        var result = await _controller.Create(request, CancellationToken.None);

        var createdResult = Assert.IsType<CreatedAtActionResult>(result.Result);
        var response = Assert.IsType<ClusterResponse>(createdResult.Value);
        Assert.Equal(60, response.OfflineThresholdSeconds);
    }

    [Fact]
    public async Task Update_ReturnsForbid_WhenNotExistsAndNoGrant()
    {
        var request = new UpdateClusterRequest("Updated", null, null, null);

        var result = await _controller.Update(Guid.NewGuid(), request, CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public async Task Update_UpdatesFields()
    {
        var owner = await SeedUser();
        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = owner.Id, Name = "Old",
            OfflineThresholdSeconds = 60, CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);
        await _db.SaveChangesAsync();
        await SeedGrant(cluster.Id, _userId, ClusterRole.Admin);

        var request = new UpdateClusterRequest("New", 120, "{\"cpu.total_pct\":30}", null);
        var result = await _controller.Update(cluster.Id, request, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<ClusterResponse>(okResult.Value);
        Assert.Equal("New", response.Name);
        Assert.Equal(120, response.OfflineThresholdSeconds);
    }

    [Fact]
    public async Task Update_ViewerRole_ReturnsForbid()
    {
        var owner = await SeedUser();
        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = owner.Id, Name = "Test",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);
        await _db.SaveChangesAsync();
        await SeedGrant(cluster.Id, _userId, ClusterRole.Viewer);

        var request = new UpdateClusterRequest("New", null, null, null);
        var result = await _controller.Update(cluster.Id, request, CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public async Task AddMember_ReturnsNotFound_WhenClusterNotExists()
    {
        var request = new AddClusterMemberRequest("someone@test.com", "Admin");

        var result = await _controller.AddMember(Guid.NewGuid(), request, CancellationToken.None);

        Assert.IsType<NotFoundResult>(result);
    }

    [Fact]
    public async Task AddMember_WithInvalidRole_ReturnsBadRequest()
    {
        var owner = await SeedUser();
        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = owner.Id, Name = "Test",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);
        await _db.SaveChangesAsync();
        await SeedGrant(cluster.Id, _userId, ClusterRole.Admin);

        var request = new AddClusterMemberRequest("someone@test.com", "SuperAdmin");

        var result = await _controller.AddMember(cluster.Id, request, CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result);
    }

    [Fact]
    public async Task AddMember_ByEmail_ExistingUser_CreatesGrant()
    {
        var owner = await SeedUser();
        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = owner.Id, Name = "Test",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);
        await _db.SaveChangesAsync();
        await SeedGrant(cluster.Id, _userId, ClusterRole.Admin);

        var member = await SeedUser("member@test.com");
        var request = new AddClusterMemberRequest("member@test.com", "Manager");

        var result = await _controller.AddMember(cluster.Id, request, CancellationToken.None);

        Assert.IsType<OkResult>(result);
        var grant = await _db.ClusterAccessGrants
            .FirstOrDefaultAsync(g => g.ClusterId == cluster.Id && g.UserId == member.Id);
        Assert.NotNull(grant);
        Assert.Equal(ClusterRole.Manager, grant.Role);
    }

    [Fact]
    public async Task AddMember_ByEmail_ExistingUser_DuplicateGrant_ReturnsConflict()
    {
        var owner = await SeedUser();
        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = owner.Id, Name = "Test",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);
        await _db.SaveChangesAsync();
        await SeedGrant(cluster.Id, _userId, ClusterRole.Admin);

        var member = await SeedUser("dup-member@test.com");
        await SeedGrant(cluster.Id, member.Id, ClusterRole.Viewer);

        var request = new AddClusterMemberRequest("dup-member@test.com", "Admin");

        var result = await _controller.AddMember(cluster.Id, request, CancellationToken.None);

        Assert.IsType<ConflictObjectResult>(result);
    }

    [Fact]
    public async Task AddMember_ByEmail_NonExistingUser_CreatesInvitation()
    {
        var owner = await SeedUser();
        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = owner.Id, Name = "Test",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);
        await _db.SaveChangesAsync();
        await SeedGrant(cluster.Id, _userId, ClusterRole.Admin);

        var request = new AddClusterMemberRequest("newuser@test.com", "Viewer");

        var result = await _controller.AddMember(cluster.Id, request, CancellationToken.None);

        Assert.IsType<OkObjectResult>(result);
        var invitation = await _db.ClusterInvitations
            .FirstOrDefaultAsync(i => i.ClusterId == cluster.Id && i.Email == "newuser@test.com");
        Assert.NotNull(invitation);
        Assert.Equal(ClusterRole.Viewer, invitation.Role);
        Assert.Equal(_userId, invitation.InvitedByUserId);
    }

    [Fact]
    public async Task AddMember_ViewerRole_ReturnsForbid()
    {
        var owner = await SeedUser();
        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = owner.Id, Name = "Test",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);
        await _db.SaveChangesAsync();
        await SeedGrant(cluster.Id, _userId, ClusterRole.Viewer);

        var request = new AddClusterMemberRequest("someone@test.com", "Viewer");
        var result = await _controller.AddMember(cluster.Id, request, CancellationToken.None);

        Assert.IsType<ForbidResult>(result);
    }

    [Fact]
    public async Task AddMember_AdminCannotGrantOwner_ReturnsForbid()
    {
        var owner = await SeedUser();
        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = owner.Id, Name = "Test",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);
        await _db.SaveChangesAsync();
        await SeedGrant(cluster.Id, _userId, ClusterRole.Admin);

        var request = new AddClusterMemberRequest("someone@test.com", "Owner");
        var result = await _controller.AddMember(cluster.Id, request, CancellationToken.None);

        Assert.IsType<ForbidResult>(result);
    }

    [Fact]
    public async Task AddMember_AdminCanGrantManager_ReturnsOk()
    {
        var owner = await SeedUser();
        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = owner.Id, Name = "Test",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);
        await _db.SaveChangesAsync();
        await SeedGrant(cluster.Id, _userId, ClusterRole.Admin);

        var member = await SeedUser();
        var request = new AddClusterMemberRequest(member.Email, "Manager");
        var result = await _controller.AddMember(cluster.Id, request, CancellationToken.None);

        Assert.IsType<OkResult>(result);
    }

    [Fact]
    public async Task RemoveMember_ReturnsNotFound_WhenNotExists()
    {
        var clusterId = Guid.NewGuid();
        await SeedGrant(clusterId, _userId, ClusterRole.Admin);

        var result = await _controller.RemoveMember(clusterId, Guid.NewGuid(), CancellationToken.None);

        Assert.IsType<NotFoundResult>(result);
    }

    [Fact]
    public async Task RemoveMember_RemovesGrant()
    {
        var clusterId = Guid.NewGuid();
        var memberId = Guid.NewGuid();
        _db.ClusterAccessGrants.Add(new ClusterAccessGrant
        {
            Id = Guid.NewGuid(), ClusterId = clusterId, UserId = memberId,
            Role = ClusterRole.Viewer, CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();
        await SeedGrant(clusterId, _userId, ClusterRole.Admin);

        var result = await _controller.RemoveMember(clusterId, memberId, CancellationToken.None);

        Assert.IsType<NoContentResult>(result);
        Assert.Null(await _db.ClusterAccessGrants
            .FirstOrDefaultAsync(g => g.ClusterId == clusterId && g.UserId == memberId));
    }

    [Fact]
    public async Task RemoveMember_ViewerRole_ReturnsForbid()
    {
        var clusterId = Guid.NewGuid();
        var memberId = Guid.NewGuid();
        _db.ClusterAccessGrants.Add(new ClusterAccessGrant
        {
            Id = Guid.NewGuid(), ClusterId = clusterId, UserId = memberId,
            Role = ClusterRole.Viewer, CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();
        await SeedGrant(clusterId, _userId, ClusterRole.Viewer);

        var result = await _controller.RemoveMember(clusterId, memberId, CancellationToken.None);

        Assert.IsType<ForbidResult>(result);
    }

    [Fact]
    public async Task RemoveMember_OwnerCannotRemoveSelf_ReturnsForbid()
    {
        var owner = await SeedUser();
        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = owner.Id, Name = "Test",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);
        await _db.SaveChangesAsync();
        await SeedGrant(cluster.Id, _userId, ClusterRole.Owner);

        var result = await _controller.RemoveMember(cluster.Id, _userId, CancellationToken.None);

        // Should return 403 Problem
        var objectResult = Assert.IsType<ObjectResult>(result);
        Assert.Equal(403, objectResult.StatusCode);
    }

    [Fact]
    public async Task RemoveMember_AdminCannotRemoveOwner_ReturnsForbid()
    {
        var clusterId = Guid.NewGuid();
        var ownerId = Guid.NewGuid();
        _db.ClusterAccessGrants.Add(new ClusterAccessGrant
        {
            Id = Guid.NewGuid(), ClusterId = clusterId, UserId = ownerId,
            Role = ClusterRole.Owner, CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();
        await SeedGrant(clusterId, _userId, ClusterRole.Admin);

        var result = await _controller.RemoveMember(clusterId, ownerId, CancellationToken.None);

        Assert.IsType<ForbidResult>(result);
    }

    [Fact]
    public async Task RemoveMember_AdminCannotRemoveAdmin_ReturnsForbid()
    {
        var clusterId = Guid.NewGuid();
        var otherAdminId = Guid.NewGuid();
        _db.ClusterAccessGrants.Add(new ClusterAccessGrant
        {
            Id = Guid.NewGuid(), ClusterId = clusterId, UserId = otherAdminId,
            Role = ClusterRole.Admin, CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();
        await SeedGrant(clusterId, _userId, ClusterRole.Admin);

        var result = await _controller.RemoveMember(clusterId, otherAdminId, CancellationToken.None);

        Assert.IsType<ForbidResult>(result);
    }

    [Fact]
    public async Task RemoveMember_OwnerCanRemoveAdmin_ReturnsNoContent()
    {
        var clusterId = Guid.NewGuid();
        var adminId = Guid.NewGuid();
        _db.ClusterAccessGrants.Add(new ClusterAccessGrant
        {
            Id = Guid.NewGuid(), ClusterId = clusterId, UserId = adminId,
            Role = ClusterRole.Admin, CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();
        await SeedGrant(clusterId, _userId, ClusterRole.Owner);

        var result = await _controller.RemoveMember(clusterId, adminId, CancellationToken.None);

        Assert.IsType<NoContentResult>(result);
    }

    [Fact]
    public async Task Delete_OwnerCanDelete_ReturnsNoContent()
    {
        var owner = await SeedUser();
        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = owner.Id, Name = "ToDelete",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);
        await _db.SaveChangesAsync();
        await SeedGrant(cluster.Id, _userId, ClusterRole.Owner);

        var result = await _controller.Delete(cluster.Id, CancellationToken.None);

        Assert.IsType<NoContentResult>(result);
        Assert.Null(await _db.Clusters.FindAsync(cluster.Id));
    }

    [Fact]
    public async Task Delete_NonOwner_ReturnsForbid()
    {
        var owner = await SeedUser();
        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = owner.Id, Name = "Undeletable",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);
        await _db.SaveChangesAsync();
        await SeedGrant(cluster.Id, _userId, ClusterRole.Admin);

        var result = await _controller.Delete(cluster.Id, CancellationToken.None);

        Assert.IsType<ForbidResult>(result);
    }

    [Fact]
    public async Task Delete_WithServers_ReturnsConflict()
    {
        var owner = await SeedUser();
        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = owner.Id, Name = "HasServers",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);
        _db.Servers.Add(new Server
        {
            Id = Guid.NewGuid(), ClusterId = cluster.Id, Name = "srv",
            Hostname = "srv.test", Os = "linux", CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();
        await SeedGrant(cluster.Id, _userId, ClusterRole.Owner);

        var result = await _controller.Delete(cluster.Id, CancellationToken.None);

        Assert.IsType<ConflictObjectResult>(result);
    }

    [Fact]
    public async Task GetMembers_ReturnsMembers()
    {
        var owner = await SeedUser();

        // Ensure _userId has a User record so the Join in GetMembers includes it
        var callerCustomer = new Customer
        {
            Id = Guid.NewGuid(), Name = "Caller Customer",
            LicenseLevel = LicenseLevel.Level360, CreatedAt = DateTime.UtcNow
        };
        _db.Customers.Add(callerCustomer);
        _db.Users.Add(new User
        {
            Id = _userId, Name = "Caller", Email = $"caller-{_userId:N}@test.com",
            PasswordHash = "not-a-real-hash",
            CustomerId = callerCustomer.Id, CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = owner.Id, Name = "Test",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);
        await _db.SaveChangesAsync();
        await SeedGrant(cluster.Id, _userId, ClusterRole.Owner);
        await SeedGrant(cluster.Id, owner.Id, ClusterRole.Admin);

        var result = await _controller.GetMembers(cluster.Id, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var members = Assert.IsType<List<ClusterMemberResponse>>(okResult.Value);
        Assert.Equal(2, members.Count);
    }

    [Fact]
    public async Task GetInvitations_ReturnsInvitations()
    {
        var owner = await SeedUser();
        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = owner.Id, Name = "Test",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);
        _db.ClusterInvitations.Add(new ClusterInvitation
        {
            Id = Guid.NewGuid(), ClusterId = cluster.Id, Email = "pending@test.com",
            Role = ClusterRole.Viewer, InvitedByUserId = _userId, CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();
        await SeedGrant(cluster.Id, _userId, ClusterRole.Admin);

        var result = await _controller.GetInvitations(cluster.Id, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var invitations = Assert.IsType<List<ClusterInvitationResponse>>(okResult.Value);
        Assert.Single(invitations);
        Assert.Equal("pending@test.com", invitations[0].Email);
    }

    [Fact]
    public async Task CancelInvitation_RemovesInvitation()
    {
        var owner = await SeedUser();
        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), OwnerId = owner.Id, Name = "Test",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);
        var invitationId = Guid.NewGuid();
        _db.ClusterInvitations.Add(new ClusterInvitation
        {
            Id = invitationId, ClusterId = cluster.Id, Email = "cancel@test.com",
            Role = ClusterRole.Viewer, InvitedByUserId = _userId, CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();
        await SeedGrant(cluster.Id, _userId, ClusterRole.Admin);

        var result = await _controller.CancelInvitation(cluster.Id, invitationId, CancellationToken.None);

        Assert.IsType<NoContentResult>(result);
        Assert.Null(await _db.ClusterInvitations.FindAsync(invitationId));
    }
}
