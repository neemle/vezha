using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Moq;
using Vezha.BusinessApi.Controllers;
using Vezha.BusinessApi.Dtos;
using Vezha.BusinessApi.Services;
using Vezha.Domain.Entities;
using Vezha.Domain.Interfaces;
using Xunit;

namespace Vezha.UnitTests.Services;

public class AuthControllerTests
{
    private readonly AuthController _controller;
    private readonly IBusinessDbContext _db;
    private readonly JwtService _jwt;

    public AuthControllerTests()
    {
        var options = new DbContextOptionsBuilder<TestDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;

        var dbContext = new TestDbContext(options);
        _db = dbContext;

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["JWT_SECRET"] = "TestSecretKeyThatIsAtLeast32CharactersLong!",
                ["JWT_ISSUER"] = "test-vezha",
                ["JWT_EXPIRY_MINUTES"] = "30",
                ["JWT_REFRESH_EXPIRY_DAYS"] = "7"
            })
            .Build();

        _jwt = new JwtService(config);
        _controller = new AuthController(_db, _jwt);
    }

    [Fact]
    public async Task Register_WithValidData_ReturnsOkWithTokens()
    {
        var request = new RegisterRequest("test@example.com", "SecurePass123!", "Test User");

        var result = await _controller.Register(request, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<TokenResponse>(okResult.Value);
        Assert.NotEmpty(response.AccessToken);
        Assert.NotEmpty(response.RefreshToken);
        Assert.True(response.ExpiresAt > DateTime.UtcNow);
    }

    [Fact]
    public async Task Register_DuplicateEmail_ReturnsConflict()
    {
        var request = new RegisterRequest("dup@example.com", "SecurePass123!", "Test User");
        await _controller.Register(request, CancellationToken.None);

        var result = await _controller.Register(request, CancellationToken.None);

        Assert.IsType<ConflictObjectResult>(result.Result);
    }

    [Fact]
    public async Task Login_WithValidCredentials_ReturnsOkWithTokens()
    {
        var registerReq = new RegisterRequest("login@example.com", "SecurePass123!", "Test User");
        await _controller.Register(registerReq, CancellationToken.None);

        var loginReq = new LoginRequest("login@example.com", "SecurePass123!");
        var result = await _controller.Login(loginReq, CancellationToken.None);

        var okResult = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<TokenResponse>(okResult.Value);
        Assert.NotEmpty(response.AccessToken);
    }

    [Fact]
    public async Task Login_WithWrongPassword_ReturnsUnauthorized()
    {
        var registerReq = new RegisterRequest("wrong@example.com", "SecurePass123!", "Test User");
        await _controller.Register(registerReq, CancellationToken.None);

        var loginReq = new LoginRequest("wrong@example.com", "WrongPassword!");
        var result = await _controller.Login(loginReq, CancellationToken.None);

        Assert.IsType<UnauthorizedObjectResult>(result.Result);
    }

    [Fact]
    public async Task Login_WithNonexistentEmail_ReturnsUnauthorized()
    {
        var loginReq = new LoginRequest("nonexistent@example.com", "Password123!");
        var result = await _controller.Login(loginReq, CancellationToken.None);

        Assert.IsType<UnauthorizedObjectResult>(result.Result);
    }

    [Fact]
    public async Task Refresh_WithValidToken_ReturnsNewTokens()
    {
        var registerReq = new RegisterRequest("refresh@example.com", "SecurePass123!", "Test User");
        var registerResult = await _controller.Register(registerReq, CancellationToken.None);
        var okResult = Assert.IsType<OkObjectResult>(registerResult.Result);
        var tokenResponse = Assert.IsType<TokenResponse>(okResult.Value);

        var refreshReq = new RefreshTokenRequest(tokenResponse.RefreshToken);
        var result = await _controller.Refresh(refreshReq, CancellationToken.None);

        var refreshOk = Assert.IsType<OkObjectResult>(result.Result);
        var newTokens = Assert.IsType<TokenResponse>(refreshOk.Value);
        Assert.NotEmpty(newTokens.AccessToken);
    }

    [Fact]
    public async Task Refresh_WithInvalidToken_ReturnsUnauthorized()
    {
        var refreshReq = new RefreshTokenRequest("invalid.token.here");
        var result = await _controller.Refresh(refreshReq, CancellationToken.None);

        Assert.IsType<UnauthorizedObjectResult>(result.Result);
    }

    [Fact]
    public async Task Refresh_WithAccessToken_ReturnsUnauthorized()
    {
        var registerReq = new RegisterRequest("access@example.com", "SecurePass123!", "Test User");
        var registerResult = await _controller.Register(registerReq, CancellationToken.None);
        var okResult = Assert.IsType<OkObjectResult>(registerResult.Result);
        var tokenResponse = Assert.IsType<TokenResponse>(okResult.Value);

        // Use access token instead of refresh token
        var refreshReq = new RefreshTokenRequest(tokenResponse.AccessToken);
        var result = await _controller.Refresh(refreshReq, CancellationToken.None);

        Assert.IsType<UnauthorizedObjectResult>(result.Result);
    }
}

/// <summary>
/// Minimal DbContext for unit testing controllers with in-memory database.
/// </summary>
public class TestDbContext : DbContext, IBusinessDbContext
{
    public TestDbContext(DbContextOptions<TestDbContext> options) : base(options) { }

    public DbSet<User> Users => Set<User>();
    public DbSet<Cluster> Clusters => Set<Cluster>();
    public DbSet<Server> Servers => Set<Server>();
    public DbSet<ClusterAccessGrant> ClusterAccessGrants => Set<ClusterAccessGrant>();
    public DbSet<EnrollmentOtp> EnrollmentOtps => Set<EnrollmentOtp>();
    public DbSet<ServerCertificate> ServerCertificates => Set<ServerCertificate>();
    public DbSet<AlertRule> AlertRules => Set<AlertRule>();
    public DbSet<Incident> Incidents => Set<Incident>();
    public DbSet<IncidentEvent> IncidentEvents => Set<IncidentEvent>();
    public DbSet<NotificationChannel> NotificationChannels => Set<NotificationChannel>();
    public DbSet<TelegramLinkToken> TelegramLinkTokens => Set<TelegramLinkToken>();
    public DbSet<AuditLog> AuditLogs => Set<AuditLog>();
    public DbSet<GeoBlock> GeoBlocks => Set<GeoBlock>();
    public DbSet<ClusterInvitation> ClusterInvitations => Set<ClusterInvitation>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<User>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => e.Email).IsUnique();
        });

        modelBuilder.Entity<Cluster>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasOne(e => e.Owner).WithMany(u => u.OwnedClusters).HasForeignKey(e => e.OwnerId);
        });

        modelBuilder.Entity<Server>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasOne(e => e.Cluster).WithMany(c => c.Servers).HasForeignKey(e => e.ClusterId);
        });

        modelBuilder.Entity<ClusterAccessGrant>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => new { e.ClusterId, e.UserId }).IsUnique();
        });

        modelBuilder.Entity<EnrollmentOtp>(entity => { entity.HasKey(e => e.Id); });
        modelBuilder.Entity<ServerCertificate>(entity => { entity.HasKey(e => e.Id); });
        modelBuilder.Entity<AlertRule>(entity => { entity.HasKey(e => e.Id); });
        modelBuilder.Entity<Incident>(entity => { entity.HasKey(e => e.Id); });
        modelBuilder.Entity<IncidentEvent>(entity => { entity.HasKey(e => e.Id); });
        modelBuilder.Entity<NotificationChannel>(entity => { entity.HasKey(e => e.Id); });
        modelBuilder.Entity<TelegramLinkToken>(entity => { entity.HasKey(e => e.Id); });
        modelBuilder.Entity<AuditLog>(entity => { entity.HasKey(e => e.Id); });
        modelBuilder.Entity<GeoBlock>(entity => { entity.HasKey(e => e.Id); });
        modelBuilder.Entity<ClusterInvitation>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => new { e.ClusterId, e.Email }).IsUnique();
        });
    }
}
