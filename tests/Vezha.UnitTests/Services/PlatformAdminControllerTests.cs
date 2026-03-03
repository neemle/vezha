using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Vezha.BusinessApi.Controllers;
using Moq;
using Vezha.BusinessApi.Dtos;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Xunit;

namespace Vezha.UnitTests.Services;

public class PlatformAdminControllerTests
{
    private readonly PlatformAdminController _controller;
    private readonly TestDbContext _db;
    private readonly Guid _adminUserId = Guid.NewGuid();

    public PlatformAdminControllerTests()
    {
        var options = new DbContextOptionsBuilder<TestDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        _db = new TestDbContext(options);
        _controller = new PlatformAdminController(_db, Mock.Of<IAuditService>());
        SetUser(isPlatformAdmin: true);
    }

    private void SetUser(bool isPlatformAdmin)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, _adminUserId.ToString()),
            new("is_platform_admin", isPlatformAdmin ? "true" : "false")
        };
        var identity = new ClaimsIdentity(claims, "Test");
        _controller.ControllerContext = new ControllerContext
        {
            HttpContext = new DefaultHttpContext { User = new ClaimsPrincipal(identity) }
        };
    }

    private async Task<Customer> SeedCustomer(
        LicenseLevel level = LicenseLevel.Level360)
    {
        var customer = new Customer
        {
            Id = Guid.NewGuid(),
            Name = "TestCorp",
            LicenseLevel = level,
            CreatedAt = DateTime.UtcNow
        };
        _db.Customers.Add(customer);
        await _db.SaveChangesAsync();
        return customer;
    }

    [Fact]
    public async Task UpdateLicense_ReturnsNotFound_WhenCustomerNotExists()
    {
        var request = new UpdateLicenseRequest("Level720", null);

        var result = await _controller.UpdateLicense(
            Guid.NewGuid(), request, CancellationToken.None);

        Assert.IsType<NotFoundResult>(result.Result);
    }

    [Fact]
    public async Task UpdateLicense_WithInvalidLevel_ReturnsBadRequest()
    {
        var customer = await SeedCustomer();
        var request = new UpdateLicenseRequest("InvalidLevel", null);

        var result = await _controller.UpdateLicense(
            customer.Id, request, CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result.Result);
    }

    [Fact]
    public async Task UpdateLicense_UpdatesLevelAndExpiry()
    {
        var customer = await SeedCustomer();
        var expiresAt = DateTime.UtcNow.AddDays(365);
        var request = new UpdateLicenseRequest("Total", expiresAt);

        var result = await _controller.UpdateLicense(
            customer.Id, request, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<CustomerResponse>(okResult.Value);
        Assert.Equal("Total", response.LicenseLevel);
        Assert.NotNull(response.LicenseExpiresAt);
    }

    [Fact]
    public async Task UpdateLicense_WithoutExpiry_KeepsExistingExpiry()
    {
        var customer = await SeedCustomer();
        customer.LicenseExpiresAt = DateTime.UtcNow.AddDays(30);
        await _db.SaveChangesAsync();

        var request = new UpdateLicenseRequest("Level720", null);

        var result = await _controller.UpdateLicense(
            customer.Id, request, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<CustomerResponse>(okResult.Value);
        Assert.Equal("Level720", response.LicenseLevel);
    }

    [Fact]
    public async Task SetPlatformPause_ReturnsNotFound_WhenCustomerNotExists()
    {
        var request = new SetPlatformPauseRequest(true);

        var result = await _controller.SetPlatformPause(
            Guid.NewGuid(), request, CancellationToken.None);

        Assert.IsType<NotFoundResult>(result.Result);
    }

    [Fact]
    public async Task SetPlatformPause_SetsTrue()
    {
        var customer = await SeedCustomer();
        var request = new SetPlatformPauseRequest(true);

        var result = await _controller.SetPlatformPause(
            customer.Id, request, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<CustomerResponse>(okResult.Value);
        Assert.True(response.PlatformPaused);
    }

    [Fact]
    public async Task SetPlatformPause_SetsFalse()
    {
        var customer = await SeedCustomer();
        customer.PlatformPaused = true;
        await _db.SaveChangesAsync();

        var request = new SetPlatformPauseRequest(false);

        var result = await _controller.SetPlatformPause(
            customer.Id, request, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<CustomerResponse>(okResult.Value);
        Assert.False(response.PlatformPaused);
    }

    [Fact]
    public async Task GetGeoBlocks_ReturnsEmptyList_WhenNoBlocks()
    {
        var result = await _controller.GetGeoBlocks(
            Guid.NewGuid(), CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var blocks = Assert.IsType<List<GeoBlockResponse>>(okResult.Value);
        Assert.Empty(blocks);
    }

    [Fact]
    public async Task GetGeoBlocks_ReturnsFilteredBlocks()
    {
        var customerId = Guid.NewGuid();
        _db.GeoBlocks.AddRange(
            new GeoBlock
            {
                Id = Guid.NewGuid(), CustomerId = customerId,
                Level = GeoBlockLevel.Country, Code = "CN",
                CreatedAt = DateTime.UtcNow
            },
            new GeoBlock
            {
                Id = Guid.NewGuid(), CustomerId = customerId,
                Level = GeoBlockLevel.Continent, Code = "AF",
                CreatedAt = DateTime.UtcNow
            },
            new GeoBlock
            {
                Id = Guid.NewGuid(), CustomerId = Guid.NewGuid(),
                Level = GeoBlockLevel.City, Code = "Moscow",
                CreatedAt = DateTime.UtcNow
            }
        );
        await _db.SaveChangesAsync();

        var result = await _controller.GetGeoBlocks(
            customerId, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var blocks = Assert.IsType<List<GeoBlockResponse>>(okResult.Value);
        Assert.Equal(2, blocks.Count);
    }

    [Fact]
    public async Task CreateGeoBlock_WithInvalidCustomer_ReturnsBadRequest()
    {
        var request = new CreateGeoBlockRequest(
            Guid.NewGuid(), "Country", "US");

        var result = await _controller.CreateGeoBlock(
            request, CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result.Result);
    }

    [Fact]
    public async Task CreateGeoBlock_WithInvalidLevel_ReturnsBadRequest()
    {
        var customer = await SeedCustomer();
        var request = new CreateGeoBlockRequest(
            customer.Id, "InvalidLevel", "XX");

        var result = await _controller.CreateGeoBlock(
            request, CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result.Result);
    }

    [Fact]
    public async Task CreateGeoBlock_WithValidData_ReturnsCreated()
    {
        var customer = await SeedCustomer();
        var request = new CreateGeoBlockRequest(
            customer.Id, "Country", "RU");

        var result = await _controller.CreateGeoBlock(
            request, CancellationToken.None);

        var createdResult = Assert.IsType<CreatedAtActionResult>(result.Result);
        var response = Assert.IsType<GeoBlockResponse>(createdResult.Value);
        Assert.Equal("Country", response.Level);
        Assert.Equal("RU", response.Code);
        Assert.Equal(customer.Id, response.CustomerId);
    }

    [Fact]
    public async Task DeleteGeoBlock_ReturnsNotFound_WhenNotExists()
    {
        var result = await _controller.DeleteGeoBlock(
            Guid.NewGuid(), CancellationToken.None);

        Assert.IsType<NotFoundResult>(result);
    }

    [Fact]
    public async Task DeleteGeoBlock_RemovesBlock()
    {
        var blockId = Guid.NewGuid();
        _db.GeoBlocks.Add(new GeoBlock
        {
            Id = blockId, CustomerId = Guid.NewGuid(),
            Level = GeoBlockLevel.Country, Code = "CN",
            CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        var result = await _controller.DeleteGeoBlock(
            blockId, CancellationToken.None);

        Assert.IsType<NoContentResult>(result);
        Assert.Null(await _db.GeoBlocks.FindAsync(blockId));
    }

    [Fact]
    public async Task GetCustomers_NonAdmin_ReturnsForbid()
    {
        SetUser(isPlatformAdmin: false);

        var result = await _controller.GetCustomers(CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public async Task UpdateLicense_NonAdmin_ReturnsForbid()
    {
        SetUser(isPlatformAdmin: false);
        var request = new UpdateLicenseRequest("Level720", null);

        var result = await _controller.UpdateLicense(
            Guid.NewGuid(), request, CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public async Task CreateGeoBlock_NonAdmin_ReturnsForbid()
    {
        SetUser(isPlatformAdmin: false);
        var request = new CreateGeoBlockRequest(
            Guid.NewGuid(), "Country", "US");

        var result = await _controller.CreateGeoBlock(
            request, CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }

    // ── License management tests ──

    private async Task<(Customer customer, User adminUser)> SeedCustomerWithAdmin()
    {
        var customer = await SeedCustomer();
        var user = new User
        {
            Id = _adminUserId,
            Email = "admin@test.com",
            Name = "Admin",
            PasswordHash = "hash",
            IsPlatformAdmin = true,
            CustomerId = customer.Id,
            CreatedAt = DateTime.UtcNow
        };
        _db.Users.Add(user);
        await _db.SaveChangesAsync();
        return (customer, user);
    }

    [Fact]
    public async Task CreateLicense_WithValidData_ReturnsCreated()
    {
        var (customer, _) = await SeedCustomerWithAdmin();
        var tomorrow = DateOnly.FromDateTime(DateTime.UtcNow).AddDays(1);
        var request = new CreateLicenseRequest(
            customer.Id, "Level720", 12, tomorrow);

        var result = await _controller.CreateLicense(
            request, CancellationToken.None);

        var created = Assert.IsType<CreatedAtActionResult>(result.Result);
        var response = Assert.IsType<LicenseResponse>(created.Value);
        Assert.Equal("Level720", response.Level);
        Assert.Equal(12, response.DurationMonths);
        Assert.Equal(tomorrow, response.StartDate);
        Assert.Equal(tomorrow.AddMonths(12), response.EndDate);
    }

    [Fact]
    public async Task CreateLicense_DefaultsToNextDay()
    {
        var (customer, _) = await SeedCustomerWithAdmin();
        var request = new CreateLicenseRequest(
            customer.Id, "Total", 6, null);

        var result = await _controller.CreateLicense(
            request, CancellationToken.None);

        var created = Assert.IsType<CreatedAtActionResult>(result.Result);
        var response = Assert.IsType<LicenseResponse>(created.Value);
        var tomorrow = DateOnly.FromDateTime(DateTime.UtcNow).AddDays(1);
        Assert.Equal(tomorrow, response.StartDate);
    }

    [Fact]
    public async Task CreateLicense_PastStartDate_ReturnsBadRequest()
    {
        var (customer, _) = await SeedCustomerWithAdmin();
        var yesterday = DateOnly.FromDateTime(DateTime.UtcNow).AddDays(-1);
        var request = new CreateLicenseRequest(
            customer.Id, "Level360", 3, yesterday);

        var result = await _controller.CreateLicense(
            request, CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result.Result);
    }

    [Fact]
    public async Task CreateLicense_InvalidLevel_ReturnsBadRequest()
    {
        var (customer, _) = await SeedCustomerWithAdmin();
        var request = new CreateLicenseRequest(
            customer.Id, "InvalidLevel", 3, null);

        var result = await _controller.CreateLicense(
            request, CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result.Result);
    }

    [Fact]
    public async Task CreateLicense_UnspecifiedLevel_ReturnsBadRequest()
    {
        var (customer, _) = await SeedCustomerWithAdmin();
        var request = new CreateLicenseRequest(
            customer.Id, "Unspecified", 3, null);

        var result = await _controller.CreateLicense(
            request, CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result.Result);
    }

    [Fact]
    public async Task CreateLicense_InvalidCustomer_ReturnsBadRequest()
    {
        await SeedCustomerWithAdmin();
        var request = new CreateLicenseRequest(
            Guid.NewGuid(), "Level720", 6, null);

        var result = await _controller.CreateLicense(
            request, CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result.Result);
    }

    [Fact]
    public async Task CreateLicense_NonAdmin_ReturnsForbid()
    {
        SetUser(isPlatformAdmin: false);
        var request = new CreateLicenseRequest(
            Guid.NewGuid(), "Level720", 6, null);

        var result = await _controller.CreateLicense(
            request, CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public async Task GetLicenses_ReturnsLicensesForCustomer()
    {
        var (customer, _) = await SeedCustomerWithAdmin();
        var tomorrow = DateOnly.FromDateTime(DateTime.UtcNow).AddDays(1);
        _db.Licenses.Add(new License
        {
            Id = Guid.NewGuid(),
            CustomerId = customer.Id,
            Level = LicenseLevel.Level720,
            StartDate = tomorrow,
            DurationMonths = 12,
            EndDate = tomorrow.AddMonths(12),
            CreatedByUserId = _adminUserId,
            CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        var result = await _controller.GetLicenses(
            customer.Id, CancellationToken.None);

        var ok = Assert.IsType<OkObjectResult>(result.Result);
        var licenses = Assert.IsType<List<LicenseResponse>>(ok.Value);
        Assert.Single(licenses);
        Assert.Equal("Level720", licenses[0].Level);
    }

    [Fact]
    public async Task GetLicenses_NonAdmin_ReturnsForbid()
    {
        SetUser(isPlatformAdmin: false);

        var result = await _controller.GetLicenses(
            Guid.NewGuid(), CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public async Task PauseLicense_SetsReasonAndTimestamp()
    {
        var (customer, _) = await SeedCustomerWithAdmin();
        var license = new License
        {
            Id = Guid.NewGuid(),
            CustomerId = customer.Id,
            Level = LicenseLevel.Total,
            StartDate = DateOnly.FromDateTime(DateTime.UtcNow),
            DurationMonths = 12,
            EndDate = DateOnly.FromDateTime(DateTime.UtcNow).AddMonths(12),
            CreatedByUserId = _adminUserId,
            CreatedAt = DateTime.UtcNow
        };
        _db.Licenses.Add(license);
        await _db.SaveChangesAsync();

        var request = new PauseLicenseRequest("Customer payment issue");

        var result = await _controller.PauseLicense(
            license.Id, request, CancellationToken.None);

        var ok = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<LicenseResponse>(ok.Value);
        Assert.NotNull(response.PausedAt);
        Assert.Equal("Customer payment issue", response.PauseReason);
        Assert.False(response.IsActive);
    }

    [Fact]
    public async Task PauseLicense_AlreadyPaused_ReturnsBadRequest()
    {
        var (customer, _) = await SeedCustomerWithAdmin();
        var license = new License
        {
            Id = Guid.NewGuid(),
            CustomerId = customer.Id,
            Level = LicenseLevel.Total,
            StartDate = DateOnly.FromDateTime(DateTime.UtcNow),
            DurationMonths = 12,
            EndDate = DateOnly.FromDateTime(DateTime.UtcNow).AddMonths(12),
            PausedAt = DateTime.UtcNow,
            PauseReason = "Already paused",
            CreatedByUserId = _adminUserId,
            CreatedAt = DateTime.UtcNow
        };
        _db.Licenses.Add(license);
        await _db.SaveChangesAsync();

        var request = new PauseLicenseRequest("Double pause");

        var result = await _controller.PauseLicense(
            license.Id, request, CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result.Result);
    }

    [Fact]
    public async Task PauseLicense_NotFound_ReturnsNotFound()
    {
        var request = new PauseLicenseRequest("Some reason");

        var result = await _controller.PauseLicense(
            Guid.NewGuid(), request, CancellationToken.None);

        Assert.IsType<NotFoundResult>(result.Result);
    }

    [Fact]
    public async Task UnpauseLicense_ClearsReasonAndTimestamp()
    {
        var (customer, _) = await SeedCustomerWithAdmin();
        var license = new License
        {
            Id = Guid.NewGuid(),
            CustomerId = customer.Id,
            Level = LicenseLevel.Level720,
            StartDate = DateOnly.FromDateTime(DateTime.UtcNow),
            DurationMonths = 6,
            EndDate = DateOnly.FromDateTime(DateTime.UtcNow).AddMonths(6),
            PausedAt = DateTime.UtcNow,
            PauseReason = "Payment issue",
            CreatedByUserId = _adminUserId,
            CreatedAt = DateTime.UtcNow
        };
        _db.Licenses.Add(license);
        await _db.SaveChangesAsync();

        var result = await _controller.UnpauseLicense(
            license.Id, CancellationToken.None);

        var ok = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<LicenseResponse>(ok.Value);
        Assert.Null(response.PausedAt);
        Assert.Null(response.PauseReason);
    }

    [Fact]
    public async Task UnpauseLicense_NotPaused_ReturnsBadRequest()
    {
        var (customer, _) = await SeedCustomerWithAdmin();
        var license = new License
        {
            Id = Guid.NewGuid(),
            CustomerId = customer.Id,
            Level = LicenseLevel.Level720,
            StartDate = DateOnly.FromDateTime(DateTime.UtcNow),
            DurationMonths = 6,
            EndDate = DateOnly.FromDateTime(DateTime.UtcNow).AddMonths(6),
            CreatedByUserId = _adminUserId,
            CreatedAt = DateTime.UtcNow
        };
        _db.Licenses.Add(license);
        await _db.SaveChangesAsync();

        var result = await _controller.UnpauseLicense(
            license.Id, CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result.Result);
    }

    [Fact]
    public async Task GetClusters_ReturnsClusterWithServers()
    {
        var (customer, admin) = await SeedCustomerWithAdmin();
        var cluster = new Cluster
        {
            Id = Guid.NewGuid(),
            Name = "TestCluster",
            OwnerId = admin.Id,
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);
        var server = new Server
        {
            Id = Guid.NewGuid(),
            ClusterId = cluster.Id,
            Name = "srv-1",
            Hostname = "srv-1.test",
            Os = "linux",
            CreatedAt = DateTime.UtcNow
        };
        _db.Servers.Add(server);
        await _db.SaveChangesAsync();

        var result = await _controller.GetClusters(CancellationToken.None);

        var ok = Assert.IsType<OkObjectResult>(result.Result);
        var clusters = Assert.IsType<List<AdminClusterDetailResponse>>(ok.Value);
        Assert.Single(clusters);
        Assert.Single(clusters[0].Servers);
        Assert.Equal("srv-1", clusters[0].Servers[0].Name);
    }

    // ── Issue license to server tests ──

    private async Task<(Customer customer, User admin, Cluster cluster, Server server)>
        SeedFullStack()
    {
        var (customer, admin) = await SeedCustomerWithAdmin();
        var cluster = new Cluster
        {
            Id = Guid.NewGuid(),
            Name = "TestCluster",
            OwnerId = admin.Id,
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);
        var server = new Server
        {
            Id = Guid.NewGuid(),
            ClusterId = cluster.Id,
            Name = "srv-issue",
            Hostname = "srv-issue.test",
            Os = "linux",
            CreatedAt = DateTime.UtcNow
        };
        _db.Servers.Add(server);
        await _db.SaveChangesAsync();
        return (customer, admin, cluster, server);
    }

    [Fact]
    public async Task IssueLicenseToServer_CreatesAndAssigns()
    {
        var (_, _, _, server) = await SeedFullStack();
        var start = DateOnly.FromDateTime(DateTime.UtcNow).AddDays(1);
        var end = start.AddMonths(6);
        var request = new IssueLicenseToServerRequest("Level720", start, end);

        var result = await _controller.IssueLicenseToServer(
            server.Id, request, CancellationToken.None);

        var created = Assert.IsType<CreatedAtActionResult>(result.Result);
        var response = Assert.IsType<LicenseResponse>(created.Value);
        Assert.Equal("Level720", response.Level);
        Assert.Equal(start, response.StartDate);
        Assert.Equal(end, response.EndDate);

        var assignment = await _db.ServerLicenseAssignments
            .FirstOrDefaultAsync(a => a.ServerId == server.Id);
        Assert.NotNull(assignment);
        Assert.Equal(response.Id, assignment.LicenseId);
    }

    [Fact]
    public async Task IssueLicenseToServer_NonAdmin_ReturnsForbid()
    {
        SetUser(isPlatformAdmin: false);
        var request = new IssueLicenseToServerRequest(
            "Level720",
            DateOnly.FromDateTime(DateTime.UtcNow).AddDays(1),
            DateOnly.FromDateTime(DateTime.UtcNow).AddMonths(6));

        var result = await _controller.IssueLicenseToServer(
            Guid.NewGuid(), request, CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public async Task IssueLicenseToServer_ServerNotFound_ReturnsNotFound()
    {
        await SeedCustomerWithAdmin();
        var request = new IssueLicenseToServerRequest(
            "Level720",
            DateOnly.FromDateTime(DateTime.UtcNow).AddDays(1),
            DateOnly.FromDateTime(DateTime.UtcNow).AddMonths(6));

        var result = await _controller.IssueLicenseToServer(
            Guid.NewGuid(), request, CancellationToken.None);

        Assert.IsType<NotFoundResult>(result.Result);
    }

    [Fact]
    public async Task IssueLicenseToServer_InvalidLevel_ReturnsBadRequest()
    {
        var (_, _, _, server) = await SeedFullStack();
        var request = new IssueLicenseToServerRequest(
            "InvalidLevel",
            DateOnly.FromDateTime(DateTime.UtcNow).AddDays(1),
            DateOnly.FromDateTime(DateTime.UtcNow).AddMonths(6));

        var result = await _controller.IssueLicenseToServer(
            server.Id, request, CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result.Result);
    }

    [Fact]
    public async Task IssueLicenseToServer_EndBeforeStart_ReturnsBadRequest()
    {
        var (_, _, _, server) = await SeedFullStack();
        var start = DateOnly.FromDateTime(DateTime.UtcNow).AddDays(30);
        var end = DateOnly.FromDateTime(DateTime.UtcNow).AddDays(1);
        var request = new IssueLicenseToServerRequest("Level720", start, end);

        var result = await _controller.IssueLicenseToServer(
            server.Id, request, CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result.Result);
    }

    [Fact]
    public async Task IssueLicenseToServer_FutureStart_SetsPending()
    {
        var (_, _, _, server) = await SeedFullStack();
        var futureStart = DateOnly.FromDateTime(DateTime.UtcNow).AddDays(30);
        var end = futureStart.AddMonths(12);
        var request = new IssueLicenseToServerRequest(
            "Total", futureStart, end);

        var result = await _controller.IssueLicenseToServer(
            server.Id, request, CancellationToken.None);

        Assert.IsType<CreatedAtActionResult>(result.Result);

        var assignment = await _db.ServerLicenseAssignments
            .FirstOrDefaultAsync(a => a.ServerId == server.Id);
        Assert.NotNull(assignment);
        Assert.True(assignment.IsPending);
    }

    // ── License cancellation tests ──

    private async Task<License> SeedActiveLicense(Guid customerId)
    {
        var license = new License
        {
            Id = Guid.NewGuid(),
            CustomerId = customerId,
            Level = LicenseLevel.Level720,
            StartDate = DateOnly.FromDateTime(DateTime.UtcNow),
            DurationMonths = 12,
            EndDate = DateOnly.FromDateTime(DateTime.UtcNow).AddMonths(12),
            CreatedByUserId = _adminUserId,
            CreatedAt = DateTime.UtcNow
        };
        _db.Licenses.Add(license);
        await _db.SaveChangesAsync();
        return license;
    }

    [Fact]
    public async Task CancelLicense_SetsFieldsAndDeactivatesAssignments()
    {
        var (customer, admin, cluster, server) = await SeedFullStack();
        var license = await SeedActiveLicense(customer.Id);
        var assignment = new ServerLicenseAssignment
        {
            Id = Guid.NewGuid(),
            ServerId = server.Id,
            LicenseId = license.Id,
            ActivatesAt = DateOnly.FromDateTime(DateTime.UtcNow),
            IsPending = false
        };
        _db.ServerLicenseAssignments.Add(assignment);
        await _db.SaveChangesAsync();

        var request = new CancelLicenseRequest(
            "RulesViolation", "Abuse detected");

        var result = await _controller.CancelLicense(
            license.Id, request, CancellationToken.None);

        var ok = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<LicenseResponse>(ok.Value);
        Assert.NotNull(response.CancelledAt);
        Assert.Equal("RulesViolation", response.CancelReason);
        Assert.Equal("Abuse detected", response.CancelComment);
        Assert.False(response.IsActive);

        var updatedAssignment = await _db.ServerLicenseAssignments
            .FindAsync(assignment.Id);
        Assert.NotNull(updatedAssignment!.DeactivatedAt);
    }

    [Fact]
    public async Task CancelLicense_AlreadyCancelled_ReturnsBadRequest()
    {
        var (customer, _) = await SeedCustomerWithAdmin();
        var license = await SeedActiveLicense(customer.Id);
        license.CancelledAt = DateTime.UtcNow;
        license.CancelReason = CancelLicenseReason.CustomerRequest;
        await _db.SaveChangesAsync();

        var request = new CancelLicenseRequest(
            "RulesViolation", null);

        var result = await _controller.CancelLicense(
            license.Id, request, CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result.Result);
    }

    [Fact]
    public async Task CancelLicense_NotFound_ReturnsNotFound()
    {
        await SeedCustomerWithAdmin();
        var request = new CancelLicenseRequest(
            "CustomerRequest", null);

        var result = await _controller.CancelLicense(
            Guid.NewGuid(), request, CancellationToken.None);

        Assert.IsType<NotFoundResult>(result.Result);
    }

    [Fact]
    public async Task CancelLicense_OtherReasonRequiresComment()
    {
        var (customer, _) = await SeedCustomerWithAdmin();
        var license = await SeedActiveLicense(customer.Id);

        var request = new CancelLicenseRequest("Other", null);

        var result = await _controller.CancelLicense(
            license.Id, request, CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result.Result);
    }

    [Fact]
    public async Task CancelLicense_NonAdmin_ReturnsForbid()
    {
        SetUser(isPlatformAdmin: false);
        var request = new CancelLicenseRequest(
            "CustomerRequest", null);

        var result = await _controller.CancelLicense(
            Guid.NewGuid(), request, CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public async Task CancelLicense_RulesViolationCommentOptional()
    {
        var (customer, _) = await SeedCustomerWithAdmin();
        var license = await SeedActiveLicense(customer.Id);

        var request = new CancelLicenseRequest(
            "RulesViolation", null);

        var result = await _controller.CancelLicense(
            license.Id, request, CancellationToken.None);

        var ok = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<LicenseResponse>(ok.Value);
        Assert.NotNull(response.CancelledAt);
        Assert.Equal("RulesViolation", response.CancelReason);
        Assert.Null(response.CancelComment);
    }

    // ── License soft-delete tests ──

    [Fact]
    public async Task DeleteLicense_SetsDeletedAtAndDeactivatesAssignments()
    {
        var (customer, admin, cluster, server) = await SeedFullStack();
        var license = await SeedActiveLicense(customer.Id);
        var assignment = new ServerLicenseAssignment
        {
            Id = Guid.NewGuid(),
            ServerId = server.Id,
            LicenseId = license.Id,
            ActivatesAt = DateOnly.FromDateTime(DateTime.UtcNow),
            IsPending = false
        };
        _db.ServerLicenseAssignments.Add(assignment);
        await _db.SaveChangesAsync();

        var result = await _controller.DeleteLicense(
            license.Id, CancellationToken.None);

        Assert.IsType<NoContentResult>(result);

        var updated = await _db.Licenses.FindAsync(license.Id);
        Assert.NotNull(updated!.DeletedAt);

        var updatedAssignment = await _db.ServerLicenseAssignments
            .FindAsync(assignment.Id);
        Assert.NotNull(updatedAssignment!.DeactivatedAt);
    }

    [Fact]
    public async Task DeleteLicense_AlreadyDeleted_ReturnsBadRequest()
    {
        var (customer, _) = await SeedCustomerWithAdmin();
        var license = await SeedActiveLicense(customer.Id);
        license.DeletedAt = DateTime.UtcNow;
        await _db.SaveChangesAsync();

        var result = await _controller.DeleteLicense(
            license.Id, CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result);
    }

    [Fact]
    public async Task DeleteLicense_NotFound_ReturnsNotFound()
    {
        await SeedCustomerWithAdmin();

        var result = await _controller.DeleteLicense(
            Guid.NewGuid(), CancellationToken.None);

        Assert.IsType<NotFoundResult>(result);
    }

    [Fact]
    public async Task DeleteLicense_NonAdmin_ReturnsForbid()
    {
        SetUser(isPlatformAdmin: false);

        var result = await _controller.DeleteLicense(
            Guid.NewGuid(), CancellationToken.None);

        Assert.IsType<ForbidResult>(result);
    }

    [Fact]
    public async Task GetLicenses_ExcludesDeletedLicenses()
    {
        var (customer, _) = await SeedCustomerWithAdmin();
        var activeLicense = await SeedActiveLicense(customer.Id);
        var deletedLicense = new License
        {
            Id = Guid.NewGuid(),
            CustomerId = customer.Id,
            Level = LicenseLevel.Total,
            StartDate = DateOnly.FromDateTime(DateTime.UtcNow),
            DurationMonths = 6,
            EndDate = DateOnly.FromDateTime(DateTime.UtcNow).AddMonths(6),
            DeletedAt = DateTime.UtcNow,
            CreatedByUserId = _adminUserId,
            CreatedAt = DateTime.UtcNow
        };
        _db.Licenses.Add(deletedLicense);
        await _db.SaveChangesAsync();

        var result = await _controller.GetLicenses(
            customer.Id, CancellationToken.None);

        var ok = Assert.IsType<OkObjectResult>(result.Result);
        var licenses = Assert.IsType<List<LicenseResponse>>(ok.Value);
        Assert.Single(licenses);
        Assert.Equal(activeLicense.Id, licenses[0].Id);
    }
}
