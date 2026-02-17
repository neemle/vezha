using Microsoft.EntityFrameworkCore;
using Vezha.Domain.Entities;
using Vezha.Domain.Interfaces;
using Vezha.Infrastructure.Data;
using Xunit;

namespace Vezha.UnitTests.Services;

public class BusinessDbContextTests
{
    private BusinessDbContext CreateContext()
    {
        var options = new DbContextOptionsBuilder<BusinessDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        var context = new BusinessDbContext(options);
        context.Database.EnsureCreated();
        return context;
    }

    [Fact]
    public void ImplementsIBusinessDbContext()
    {
        using var context = CreateContext();

        Assert.IsAssignableFrom<IBusinessDbContext>(context);
    }

    [Fact]
    public void AllDbSetProperties_AreNotNull()
    {
        using var context = CreateContext();

        Assert.NotNull(context.Users);
        Assert.NotNull(context.Clusters);
        Assert.NotNull(context.Servers);
        Assert.NotNull(context.ClusterAccessGrants);
        Assert.NotNull(context.EnrollmentOtps);
        Assert.NotNull(context.ServerCertificates);
        Assert.NotNull(context.AlertRules);
        Assert.NotNull(context.Incidents);
        Assert.NotNull(context.IncidentEvents);
        Assert.NotNull(context.NotificationChannels);
        Assert.NotNull(context.TelegramLinkTokens);
        Assert.NotNull(context.AuditLogs);
        Assert.NotNull(context.GeoBlocks);
    }

    [Fact]
    public async Task CanAddAndRetrieveUser()
    {
        using var context = CreateContext();

        var user = new User
        {
            Id = Guid.NewGuid(),
            Email = "test@example.com",
            PasswordHash = "hash",
            Name = "Test",
            CreatedAt = DateTime.UtcNow,
            UpdatedAt = DateTime.UtcNow
        };

        context.Users.Add(user);
        await context.SaveChangesAsync();

        var retrieved = await context.Users.FindAsync(user.Id);
        Assert.NotNull(retrieved);
        Assert.Equal("test@example.com", retrieved.Email);
    }

    [Fact]
    public async Task CanAddAndRetrieveClusterWithOwner()
    {
        using var context = CreateContext();

        var owner = new User
        {
            Id = Guid.NewGuid(),
            Name = "TestCorp",
            Email = "test@example.com",
            PasswordHash = "hash",
            CreatedAt = DateTime.UtcNow
        };
        context.Users.Add(owner);

        var cluster = new Cluster
        {
            Id = Guid.NewGuid(),
            OwnerId = owner.Id,
            Name = "Prod",
            CreatedAt = DateTime.UtcNow
        };
        context.Clusters.Add(cluster);
        await context.SaveChangesAsync();

        var retrieved = await context.Clusters
            .Include(c => c.Owner)
            .FirstAsync(c => c.Id == cluster.Id);

        Assert.Equal("TestCorp", retrieved.Owner.Name);
    }

    [Fact]
    public void UserEmail_HasUniqueIndex_InModel()
    {
        using var context = CreateContext();
        var entityType = context.Model.FindEntityType(typeof(User))!;
        var emailIndex = entityType.GetIndexes()
            .FirstOrDefault(i => i.Properties.Any(p => p.Name == "Email"));

        Assert.NotNull(emailIndex);
        Assert.True(emailIndex.IsUnique);
    }

    [Fact]
    public void ClusterAccessGrant_HasCompositeUniqueIndex_InModel()
    {
        using var context = CreateContext();
        var entityType = context.Model.FindEntityType(typeof(ClusterAccessGrant))!;
        var compositeIndex = entityType.GetIndexes()
            .FirstOrDefault(i => i.Properties.Count == 2 &&
                                  i.Properties.Any(p => p.Name == "ClusterId") &&
                                  i.Properties.Any(p => p.Name == "UserId"));

        Assert.NotNull(compositeIndex);
        Assert.True(compositeIndex.IsUnique);
    }

    [Fact]
    public async Task SaveChangesAsync_ReturnsAffectedCount()
    {
        using var context = CreateContext();

        context.Users.Add(new User
        {
            Id = Guid.NewGuid(), Email = "save-test@example.com",
            PasswordHash = "hash", Name = "Test", CreatedAt = DateTime.UtcNow
        });

        var count = await context.SaveChangesAsync();
        Assert.Equal(1, count);
    }
}
