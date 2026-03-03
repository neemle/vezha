using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Moq;
using Vezha.AlertEvaluator.Services;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Vezha.Infrastructure.Data;
using Vezha.UnitTests.Helpers;
using Xunit;

namespace Vezha.UnitTests.Services;

public class LicenseActivationServiceTests
{
    private readonly BusinessDbContext _db;
    private readonly LicenseActivationService _service;

    public LicenseActivationServiceTests()
    {
        var (factory, db) = TestDbContextHelper.CreateScopeFactory();
        _db = db;
        _service = new LicenseActivationService(
            factory.Object,
            Mock.Of<ILogger<LicenseActivationService>>());
    }

    private async Task<(Customer customer, User user, Cluster cluster, Server server)>
        SeedServerAsync()
    {
        var customer = new Customer
        {
            Id = Guid.NewGuid(), Name = "TestCorp",
            LicenseLevel = LicenseLevel.Level360,
            CreatedAt = DateTime.UtcNow
        };
        _db.Customers.Add(customer);

        var user = new User
        {
            Id = Guid.NewGuid(), Email = "a@t.com", Name = "A",
            PasswordHash = "h", CustomerId = customer.Id,
            CreatedAt = DateTime.UtcNow
        };
        _db.Users.Add(user);

        var cluster = new Cluster
        {
            Id = Guid.NewGuid(), Name = "C1",
            OwnerId = user.Id, CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);

        var server = new Server
        {
            Id = Guid.NewGuid(), ClusterId = cluster.Id,
            Name = "S1", Hostname = "s1", Os = "linux",
            CreatedAt = DateTime.UtcNow
        };
        _db.Servers.Add(server);

        await _db.SaveChangesAsync();
        return (customer, user, cluster, server);
    }

    private License CreateLicense(
        Guid customerId, Guid createdByUserId,
        DateOnly start, int months,
        LicenseLevel level = LicenseLevel.Level720)
    {
        return new License
        {
            Id = Guid.NewGuid(),
            CustomerId = customerId,
            Level = level,
            StartDate = start,
            DurationMonths = months,
            EndDate = start.AddMonths(months),
            CreatedByUserId = createdByUserId,
            CreatedAt = DateTime.UtcNow
        };
    }

    [Fact]
    public async Task ActivatesPendingAssignments()
    {
        var (customer, user, _, server) = await SeedServerAsync();
        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        var license = CreateLicense(customer.Id, user.Id, today, 12);
        _db.Licenses.Add(license);

        var assignment = new ServerLicenseAssignment
        {
            Id = Guid.NewGuid(),
            ServerId = server.Id,
            LicenseId = license.Id,
            ActivatesAt = today,
            IsPending = true
        };
        _db.ServerLicenseAssignments.Add(assignment);
        await _db.SaveChangesAsync();

        await _service.RunActivationAsync(CancellationToken.None);

        var updated = await _db.ServerLicenseAssignments
            .FindAsync(assignment.Id);
        Assert.False(updated!.IsPending);
    }

    [Fact]
    public async Task DeactivatesCurrentWhenNewActivates()
    {
        var (customer, user, _, server) = await SeedServerAsync();
        var today = DateOnly.FromDateTime(DateTime.UtcNow);

        var oldLicense = CreateLicense(
            customer.Id, user.Id, today.AddMonths(-6), 12);
        _db.Licenses.Add(oldLicense);

        var currentAssignment = new ServerLicenseAssignment
        {
            Id = Guid.NewGuid(),
            ServerId = server.Id,
            LicenseId = oldLicense.Id,
            ActivatesAt = today.AddMonths(-6),
            IsPending = false
        };
        _db.ServerLicenseAssignments.Add(currentAssignment);

        var newLicense = CreateLicense(
            customer.Id, user.Id, today, 12, LicenseLevel.Total);
        _db.Licenses.Add(newLicense);

        var pendingAssignment = new ServerLicenseAssignment
        {
            Id = Guid.NewGuid(),
            ServerId = server.Id,
            LicenseId = newLicense.Id,
            ActivatesAt = today,
            IsPending = true
        };
        _db.ServerLicenseAssignments.Add(pendingAssignment);
        await _db.SaveChangesAsync();

        await _service.RunActivationAsync(CancellationToken.None);

        var old = await _db.ServerLicenseAssignments
            .FindAsync(currentAssignment.Id);
        Assert.NotNull(old!.DeactivatedAt);

        var active = await _db.ServerLicenseAssignments
            .FindAsync(pendingAssignment.Id);
        Assert.False(active!.IsPending);
    }

    [Fact]
    public async Task DeactivatesExpiredLicenseAssignments()
    {
        var (customer, user, _, server) = await SeedServerAsync();
        var today = DateOnly.FromDateTime(DateTime.UtcNow);

        var expired = CreateLicense(
            customer.Id, user.Id, today.AddMonths(-13), 12);
        _db.Licenses.Add(expired);

        var assignment = new ServerLicenseAssignment
        {
            Id = Guid.NewGuid(),
            ServerId = server.Id,
            LicenseId = expired.Id,
            ActivatesAt = today.AddMonths(-13),
            IsPending = false
        };
        _db.ServerLicenseAssignments.Add(assignment);
        await _db.SaveChangesAsync();

        await _service.RunActivationAsync(CancellationToken.None);

        var updated = await _db.ServerLicenseAssignments
            .FindAsync(assignment.Id);
        Assert.NotNull(updated!.DeactivatedAt);
    }

    [Fact]
    public async Task WritesDailyLogs()
    {
        var (customer, user, _, server) = await SeedServerAsync();
        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        var license = CreateLicense(customer.Id, user.Id, today, 12);
        _db.Licenses.Add(license);

        var assignment = new ServerLicenseAssignment
        {
            Id = Guid.NewGuid(),
            ServerId = server.Id,
            LicenseId = license.Id,
            ActivatesAt = today,
            IsPending = false
        };
        _db.ServerLicenseAssignments.Add(assignment);
        await _db.SaveChangesAsync();

        await _service.RunActivationAsync(CancellationToken.None);

        var log = await _db.DailyLicenseLogs
            .FirstOrDefaultAsync(l => l.ServerId == server.Id && l.Date == today);
        Assert.NotNull(log);
        Assert.Equal(license.Id, log!.LicenseId);
        Assert.Equal(LicenseLevel.Total, log.Level);
    }

    [Fact]
    public async Task WritesDailyLog_NoLicense_UsesUnspecified()
    {
        var (_, _, _, server) = await SeedServerAsync();
        var today = DateOnly.FromDateTime(DateTime.UtcNow);

        await _service.RunActivationAsync(CancellationToken.None);

        var log = await _db.DailyLicenseLogs
            .FirstOrDefaultAsync(l => l.ServerId == server.Id && l.Date == today);
        Assert.NotNull(log);
        Assert.Null(log!.LicenseId);
        Assert.Equal(LicenseLevel.Total, log.Level);
    }

    [Fact]
    public async Task DoesNotDuplicateDailyLogs()
    {
        var (_, _, _, server) = await SeedServerAsync();
        var today = DateOnly.FromDateTime(DateTime.UtcNow);

        await _service.RunActivationAsync(CancellationToken.None);
        await _service.RunActivationAsync(CancellationToken.None);

        var count = await _db.DailyLicenseLogs
            .CountAsync(l => l.ServerId == server.Id && l.Date == today);
        Assert.Equal(1, count);
    }
}
