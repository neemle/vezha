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

public class PlatformAdminControllerTests
{
    private readonly PlatformAdminController _controller;
    private readonly TestDbContext _db;

    public PlatformAdminControllerTests()
    {
        var options = new DbContextOptionsBuilder<TestDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        _db = new TestDbContext(options);
        _controller = new PlatformAdminController(_db);
        SetUser(isPlatformAdmin: true);
    }

    private void SetUser(bool isPlatformAdmin)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, Guid.NewGuid().ToString()),
            new("is_platform_admin", isPlatformAdmin ? "true" : "false")
        };
        var identity = new ClaimsIdentity(claims, "Test");
        _controller.ControllerContext = new ControllerContext
        {
            HttpContext = new DefaultHttpContext { User = new ClaimsPrincipal(identity) }
        };
    }

    private async Task<User> SeedUser(LicenseLevel level = LicenseLevel.Level360)
    {
        var user = new User
        {
            Id = Guid.NewGuid(), Name = "TestCorp", Email = $"user-{Guid.NewGuid():N}@test.com",
            PasswordHash = "not-a-real-hash",
            LicenseLevel = level,
            IpMismatchPolicy = IpMismatchPolicy.Reject, CreatedAt = DateTime.UtcNow
        };
        _db.Users.Add(user);
        await _db.SaveChangesAsync();
        return user;
    }

    [Fact]
    public async Task UpdateLicense_ReturnsNotFound_WhenUserNotExists()
    {
        var request = new UpdateLicenseRequest("Level720", null);

        var result = await _controller.UpdateLicense(Guid.NewGuid(), request, CancellationToken.None);

        Assert.IsType<NotFoundResult>(result.Result);
    }

    [Fact]
    public async Task UpdateLicense_WithInvalidLevel_ReturnsBadRequest()
    {
        var user = await SeedUser();
        var request = new UpdateLicenseRequest("InvalidLevel", null);

        var result = await _controller.UpdateLicense(user.Id, request, CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result.Result);
    }

    [Fact]
    public async Task UpdateLicense_UpdatesLevelAndExpiry()
    {
        var user = await SeedUser();
        var expiresAt = DateTime.UtcNow.AddDays(365);
        var request = new UpdateLicenseRequest("Total", expiresAt);

        var result = await _controller.UpdateLicense(user.Id, request, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<UserLicenseResponse>(okResult.Value);
        Assert.Equal("Total", response.LicenseLevel);
        Assert.NotNull(response.LicenseExpiresAt);
    }

    [Fact]
    public async Task UpdateLicense_WithoutExpiry_KeepsExistingExpiry()
    {
        var user = await SeedUser();
        user.LicenseExpiresAt = DateTime.UtcNow.AddDays(30);
        await _db.SaveChangesAsync();

        var request = new UpdateLicenseRequest("Level720", null);

        var result = await _controller.UpdateLicense(user.Id, request, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<UserLicenseResponse>(okResult.Value);
        Assert.Equal("Level720", response.LicenseLevel);
    }

    [Fact]
    public async Task SetPlatformPause_ReturnsNotFound_WhenUserNotExists()
    {
        var request = new SetPlatformPauseRequest(true);

        var result = await _controller.SetPlatformPause(Guid.NewGuid(), request, CancellationToken.None);

        Assert.IsType<NotFoundResult>(result.Result);
    }

    [Fact]
    public async Task SetPlatformPause_SetsTrue()
    {
        var user = await SeedUser();
        var request = new SetPlatformPauseRequest(true);

        var result = await _controller.SetPlatformPause(user.Id, request, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<UserLicenseResponse>(okResult.Value);
        Assert.True(response.PlatformPaused);
    }

    [Fact]
    public async Task SetPlatformPause_SetsFalse()
    {
        var user = await SeedUser();
        user.PlatformPaused = true;
        await _db.SaveChangesAsync();

        var request = new SetPlatformPauseRequest(false);

        var result = await _controller.SetPlatformPause(user.Id, request, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<UserLicenseResponse>(okResult.Value);
        Assert.False(response.PlatformPaused);
    }

    [Fact]
    public async Task UpdateIpPolicy_ReturnsNotFound_WhenUserNotExists()
    {
        var request = new UpdateIpPolicyRequest("Allow");

        var result = await _controller.UpdateIpPolicy(Guid.NewGuid(), request, CancellationToken.None);

        Assert.IsType<NotFoundResult>(result.Result);
    }

    [Fact]
    public async Task UpdateIpPolicy_WithInvalidPolicy_ReturnsBadRequest()
    {
        var user = await SeedUser();
        var request = new UpdateIpPolicyRequest("Invalid");

        var result = await _controller.UpdateIpPolicy(user.Id, request, CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result.Result);
    }

    [Fact]
    public async Task UpdateIpPolicy_UpdatesPolicy()
    {
        var user = await SeedUser();
        var request = new UpdateIpPolicyRequest("Allow");

        var result = await _controller.UpdateIpPolicy(user.Id, request, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<UserLicenseResponse>(okResult.Value);
        Assert.Equal("Allow", response.IpMismatchPolicy);
    }

    [Fact]
    public async Task GetGeoBlocks_ReturnsEmptyList_WhenNoBlocks()
    {
        var result = await _controller.GetGeoBlocks(Guid.NewGuid(), CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var blocks = Assert.IsType<List<GeoBlockResponse>>(okResult.Value);
        Assert.Empty(blocks);
    }

    [Fact]
    public async Task GetGeoBlocks_ReturnsFilteredBlocks()
    {
        var userId = Guid.NewGuid();
        _db.GeoBlocks.AddRange(
            new GeoBlock
            {
                Id = Guid.NewGuid(), UserId = userId,
                Level = GeoBlockLevel.Country, Code = "CN",
                CreatedAt = DateTime.UtcNow
            },
            new GeoBlock
            {
                Id = Guid.NewGuid(), UserId = userId,
                Level = GeoBlockLevel.Continent, Code = "AF",
                CreatedAt = DateTime.UtcNow
            },
            new GeoBlock
            {
                Id = Guid.NewGuid(), UserId = Guid.NewGuid(),
                Level = GeoBlockLevel.City, Code = "Moscow",
                CreatedAt = DateTime.UtcNow
            }
        );
        await _db.SaveChangesAsync();

        var result = await _controller.GetGeoBlocks(userId, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var blocks = Assert.IsType<List<GeoBlockResponse>>(okResult.Value);
        Assert.Equal(2, blocks.Count);
    }

    [Fact]
    public async Task CreateGeoBlock_WithInvalidUser_ReturnsBadRequest()
    {
        var request = new CreateGeoBlockRequest(Guid.NewGuid(), "Country", "US");

        var result = await _controller.CreateGeoBlock(request, CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result.Result);
    }

    [Fact]
    public async Task CreateGeoBlock_WithInvalidLevel_ReturnsBadRequest()
    {
        var user = await SeedUser();
        var request = new CreateGeoBlockRequest(user.Id, "InvalidLevel", "XX");

        var result = await _controller.CreateGeoBlock(request, CancellationToken.None);

        Assert.IsType<BadRequestObjectResult>(result.Result);
    }

    [Fact]
    public async Task CreateGeoBlock_WithValidData_ReturnsCreated()
    {
        var user = await SeedUser();
        var request = new CreateGeoBlockRequest(user.Id, "Country", "RU");

        var result = await _controller.CreateGeoBlock(request, CancellationToken.None);

        var createdResult = Assert.IsType<CreatedAtActionResult>(result.Result);
        var response = Assert.IsType<GeoBlockResponse>(createdResult.Value);
        Assert.Equal("Country", response.Level);
        Assert.Equal("RU", response.Code);
        Assert.Equal(user.Id, response.UserId);
    }

    [Fact]
    public async Task DeleteGeoBlock_ReturnsNotFound_WhenNotExists()
    {
        var result = await _controller.DeleteGeoBlock(Guid.NewGuid(), CancellationToken.None);

        Assert.IsType<NotFoundResult>(result);
    }

    [Fact]
    public async Task DeleteGeoBlock_RemovesBlock()
    {
        var blockId = Guid.NewGuid();
        _db.GeoBlocks.Add(new GeoBlock
        {
            Id = blockId, UserId = Guid.NewGuid(),
            Level = GeoBlockLevel.Country, Code = "CN",
            CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();

        var result = await _controller.DeleteGeoBlock(blockId, CancellationToken.None);

        Assert.IsType<NoContentResult>(result);
        Assert.Null(await _db.GeoBlocks.FindAsync(blockId));
    }

    [Fact]
    public async Task GetUsers_NonAdmin_ReturnsForbid()
    {
        SetUser(isPlatformAdmin: false);

        var result = await _controller.GetUsers(CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public async Task UpdateLicense_NonAdmin_ReturnsForbid()
    {
        SetUser(isPlatformAdmin: false);
        var request = new UpdateLicenseRequest("Level720", null);

        var result = await _controller.UpdateLicense(Guid.NewGuid(), request, CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }

    [Fact]
    public async Task CreateGeoBlock_NonAdmin_ReturnsForbid()
    {
        SetUser(isPlatformAdmin: false);
        var request = new CreateGeoBlockRequest(Guid.NewGuid(), "Country", "US");

        var result = await _controller.CreateGeoBlock(request, CancellationToken.None);

        Assert.IsType<ForbidResult>(result.Result);
    }
}
