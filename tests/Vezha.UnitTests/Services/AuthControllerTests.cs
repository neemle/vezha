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
    public DbSet<AlertRuleGroup> AlertRuleGroups => Set<AlertRuleGroup>();
    public DbSet<ProcessFavorite> ProcessFavorites => Set<ProcessFavorite>();
    public DbSet<Incident> Incidents => Set<Incident>();
    public DbSet<IncidentEvent> IncidentEvents => Set<IncidentEvent>();
    public DbSet<NotificationChannel> NotificationChannels => Set<NotificationChannel>();
    public DbSet<TelegramLinkToken> TelegramLinkTokens => Set<TelegramLinkToken>();
    public DbSet<AuditLog> AuditLogs => Set<AuditLog>();
    public DbSet<GeoBlock> GeoBlocks => Set<GeoBlock>();
    public DbSet<ClusterInvitation> ClusterInvitations => Set<ClusterInvitation>();
    public DbSet<Customer> Customers => Set<Customer>();
    public DbSet<License> Licenses => Set<License>();
    public DbSet<ServerLicenseAssignment> ServerLicenseAssignments => Set<ServerLicenseAssignment>();
    public DbSet<DailyLicenseLog> DailyLicenseLogs => Set<DailyLicenseLog>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<Customer>(entity =>
        {
            entity.HasKey(e => e.Id);
        });

        modelBuilder.Entity<User>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => e.Email).IsUnique();
            entity.HasOne(e => e.Customer).WithMany(c => c.Users).HasForeignKey(e => e.CustomerId);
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
            entity.HasOne(e => e.Cluster).WithMany(c => c.AccessGrants).HasForeignKey(e => e.ClusterId);
            entity.HasOne(e => e.User).WithMany(u => u.ClusterAccessGrants).HasForeignKey(e => e.UserId);
        });

        modelBuilder.Entity<EnrollmentOtp>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasOne(e => e.Cluster).WithMany().HasForeignKey(e => e.ClusterId);
            entity.HasOne(e => e.Server).WithMany().HasForeignKey(e => e.ServerId);
        });

        modelBuilder.Entity<ServerCertificate>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasOne(e => e.Server).WithMany(s => s.Certificates).HasForeignKey(e => e.ServerId);
        });

        modelBuilder.Entity<AlertRule>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasOne(e => e.User).WithMany(u => u.AlertRules).HasForeignKey(e => e.UserId);
            entity.HasOne(e => e.Cluster).WithMany(c => c.AlertRules).HasForeignKey(e => e.ClusterId);
            entity.HasOne(e => e.TargetUser).WithMany().HasForeignKey(e => e.TargetUserId);
            entity.HasOne(e => e.Group).WithMany(g => g.Rules).HasForeignKey(e => e.GroupId);
        });

        modelBuilder.Entity<AlertRuleGroup>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasOne(e => e.User).WithMany(u => u.AlertRuleGroups).HasForeignKey(e => e.UserId);
            entity.HasOne(e => e.Cluster).WithMany(c => c.AlertRuleGroups).HasForeignKey(e => e.ClusterId);
        });

        modelBuilder.Entity<ProcessFavorite>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasOne(e => e.User).WithMany(u => u.ProcessFavorites).HasForeignKey(e => e.UserId);
            entity.HasOne(e => e.Cluster).WithMany(c => c.ProcessFavorites).HasForeignKey(e => e.ClusterId);
            entity.HasIndex(e => new { e.ClusterId, e.CmdlinePattern }).IsUnique();
        });

        modelBuilder.Entity<Incident>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasOne(e => e.Cluster).WithMany(c => c.Incidents).HasForeignKey(e => e.ClusterId);
            entity.HasOne(e => e.Server).WithMany(s => s.Incidents).HasForeignKey(e => e.ServerId);
        });

        modelBuilder.Entity<IncidentEvent>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasOne(e => e.Incident).WithMany(i => i.Events).HasForeignKey(e => e.IncidentId);
        });

        modelBuilder.Entity<NotificationChannel>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasOne(e => e.User).WithMany(u => u.NotificationChannels).HasForeignKey(e => e.UserId);
        });

        modelBuilder.Entity<TelegramLinkToken>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasOne(e => e.User).WithMany().HasForeignKey(e => e.UserId);
        });

        modelBuilder.Entity<AuditLog>(entity => { entity.HasKey(e => e.Id); });

        modelBuilder.Entity<GeoBlock>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasOne(e => e.Customer).WithMany(c => c.GeoBlocks).HasForeignKey(e => e.CustomerId);
        });

        modelBuilder.Entity<ClusterInvitation>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => new { e.ClusterId, e.Email }).IsUnique();
            entity.HasOne(e => e.Cluster).WithMany(c => c.Invitations).HasForeignKey(e => e.ClusterId);
            entity.HasOne(e => e.InvitedByUser).WithMany().HasForeignKey(e => e.InvitedByUserId);
        });

        modelBuilder.Entity<License>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasOne(e => e.Customer).WithMany().HasForeignKey(e => e.CustomerId);
            entity.HasOne(e => e.CreatedBy).WithMany().HasForeignKey(e => e.CreatedByUserId);
        });

        modelBuilder.Entity<ServerLicenseAssignment>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasOne(e => e.Server).WithMany().HasForeignKey(e => e.ServerId);
            entity.HasOne(e => e.License).WithMany(l => l.Assignments).HasForeignKey(e => e.LicenseId);
        });

        modelBuilder.Entity<DailyLicenseLog>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasOne(e => e.Server).WithMany().HasForeignKey(e => e.ServerId);
            entity.HasOne(e => e.License).WithMany().HasForeignKey(e => e.LicenseId);
            entity.HasIndex(e => new { e.ServerId, e.Date }).IsUnique();
        });
    }
}
