using System.Data.Common;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Amazon.S3;
using Xunit;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.IdentityModel.Tokens;
using Moq;
using NATS.Client.Core;
using StackExchange.Redis;
using Vezha.BusinessApi;
using Vezha.Domain.Interfaces;
using Vezha.Infrastructure.Data;
using Vezha.IntegrationTests.Helpers;

namespace Vezha.IntegrationTests.Fixtures;

public class VezhaWebApplicationFactory : WebApplicationFactory<Vezha.BusinessApi.Program>, IAsyncLifetime
{
    public const string TestJwtSecret = "TestSecretKeyThatIsAtLeast32CharactersLong!";
    public const string TestJwtIssuer = "test-vezha";

    private DbConnection? _dbConnection;

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");

        builder.UseSetting("JWT_SECRET", TestJwtSecret);
        builder.UseSetting("JWT_ISSUER", TestJwtIssuer);
        builder.UseSetting("JWT_EXPIRY_MINUTES", "60");
        builder.UseSetting("JWT_REFRESH_EXPIRY_DAYS", "7");

        builder.ConfigureServices(services =>
        {
            // Remove existing BusinessDbContext registrations
            services.RemoveAll<DbContextOptions<BusinessDbContext>>();
            services.RemoveAll<BusinessDbContext>();
            services.RemoveAll<IBusinessDbContext>();

            // Create a persistent SQLite in-memory connection
            _dbConnection = new SqliteConnection("DataSource=:memory:");
            _dbConnection.Open();

            // Register options manually to avoid dual-provider conflict in EF Core 10
            var optionsBuilder = new DbContextOptionsBuilder<BusinessDbContext>();
            optionsBuilder.UseSqlite(_dbConnection);
            services.AddSingleton(optionsBuilder.Options);
            services.AddScoped<BusinessDbContext>();
            services.AddScoped<IBusinessDbContext>(sp => sp.GetRequiredService<BusinessDbContext>());

            // Remove MetricsDbContext (not used in BusinessApi integration tests)
            services.RemoveAll<DbContextOptions<MetricsDbContext>>();
            services.RemoveAll<MetricsDbContext>();
            services.RemoveAll<MetricsDbInitializer>();

            // Remove Redis (IConnectionMultiplexer)
            services.RemoveAll<IConnectionMultiplexer>();
            var mockRedis = new Mock<IConnectionMultiplexer>();
            var mockRedisDb = new Mock<IDatabase>();
            mockRedis
                .Setup(x => x.GetDatabase(It.IsAny<int>(), It.IsAny<object>()))
                .Returns(mockRedisDb.Object);
            services.AddSingleton(mockRedis.Object);

            // Replace ISessionLeaseService with in-memory
            services.RemoveAll<ISessionLeaseService>();
            services.AddSingleton<ISessionLeaseService, InMemorySessionLeaseService>();

            // Replace IAlertWindowService with in-memory
            services.RemoveAll<IAlertWindowService>();
            services.AddSingleton<IAlertWindowService, InMemoryAlertWindowService>();

            // Replace IActiveSessionTracker with mock
            services.RemoveAll<IActiveSessionTracker>();
            var mockSessionTracker = new Mock<IActiveSessionTracker>();
            mockSessionTracker
                .Setup(x => x.TrackStartAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()))
                .Returns(Task.CompletedTask);
            mockSessionTracker
                .Setup(x => x.TrackEndAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()))
                .Returns(Task.CompletedTask);
            mockSessionTracker
                .Setup(x => x.GetActiveCountAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(0L);
            services.AddSingleton(mockSessionTracker.Object);

            // Replace IConfigCacheService with mock
            services.RemoveAll<IConfigCacheService>();
            var mockConfigCache = new Mock<IConfigCacheService>();
            mockConfigCache.Setup(x => x.GetAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync((string?)null);
            mockConfigCache.Setup(x => x.SetAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<TimeSpan?>(), It.IsAny<CancellationToken>()))
                .Returns(Task.CompletedTask);
            mockConfigCache.Setup(x => x.RemoveAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
                .Returns(Task.CompletedTask);
            services.AddSingleton(mockConfigCache.Object);

            // Replace IAuditExportStorage with mock
            services.RemoveAll<IAmazonS3>();
            services.RemoveAll<IAuditExportStorage>();
            var mockAuditExportStorage = new Mock<IAuditExportStorage>();
            mockAuditExportStorage
                .Setup(x => x.UploadAsync(It.IsAny<string>(), It.IsAny<Stream>(), It.IsAny<CancellationToken>()))
                .Returns(Task.CompletedTask);
            services.AddSingleton(mockAuditExportStorage.Object);

            // Replace IGeoIpService with mock
            services.RemoveAll<IGeoIpService>();
            var mockGeoIp = new Mock<IGeoIpService>();
            mockGeoIp.Setup(x => x.Lookup(It.IsAny<string>())).Returns((GeoIpResult?)null);
            services.AddSingleton(mockGeoIp.Object);

            // Replace ICertificateAuthority with mock
            services.RemoveAll<ICertificateAuthority>();
            var mockCa = new Mock<ICertificateAuthority>();
            mockCa.Setup(x => x.MintClientCert(It.IsAny<Guid>()))
                .Returns((Guid serverId) => new MintedCertificate(
                    CertPem: Encoding.UTF8.GetBytes("test-cert"),
                    KeyPem: Encoding.UTF8.GetBytes("test-key"),
                    CaChainPem: Encoding.UTF8.GetBytes("test-ca"),
                    NotBefore: DateTime.UtcNow,
                    NotAfter: DateTime.UtcNow.AddYears(1),
                    Serial: Guid.NewGuid().ToString()));
            services.AddSingleton(mockCa.Object);

            // Replace IMetricsWriter with mock
            services.RemoveAll<IMetricsWriter>();
            var mockMetrics = new Mock<IMetricsWriter>();
            mockMetrics
                .Setup(x => x.WriteHostMetricsAsync(It.IsAny<IReadOnlyList<HostMetricRow>>(), It.IsAny<CancellationToken>()))
                .Returns(Task.CompletedTask);
            mockMetrics
                .Setup(x => x.WriteProcessMetricsAsync(It.IsAny<IReadOnlyList<ProcessMetricRow>>(), It.IsAny<CancellationToken>()))
                .Returns(Task.CompletedTask);
            services.AddSingleton(mockMetrics.Object);

            // Replace IAuditService with mock
            services.RemoveAll<IAuditService>();
            var mockAudit = new Mock<IAuditService>();
            mockAudit
                .Setup(x => x.AppendAsync(
                    It.IsAny<Guid>(),
                    It.IsAny<Domain.Enums.ActorType>(),
                    It.IsAny<string>(),
                    It.IsAny<Domain.Enums.AuditAction>(),
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<string?>(),
                    It.IsAny<string?>(),
                    It.IsAny<CancellationToken>()))
                .Returns(Task.CompletedTask);
            services.AddSingleton(mockAudit.Object);

            // Replace ILiveViewPublisher with mock
            services.RemoveAll<ILiveViewPublisher>();
            var mockLiveViewPublisher = new Mock<ILiveViewPublisher>();
            services.AddSingleton(mockLiveViewPublisher.Object);

            // Replace IMetricsReader with mock
            services.RemoveAll<IMetricsReader>();
            var mockMetricsReader = new Mock<IMetricsReader>();
            mockMetricsReader
                .Setup(x => x.GetLatestHostMetricsAsync(It.IsAny<IEnumerable<Guid>>(), It.IsAny<DateTime>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(Array.Empty<LatestHostMetric>());
            mockMetricsReader
                .Setup(x => x.GetLatestProcessMetricsAsync(It.IsAny<IEnumerable<Guid>>(), It.IsAny<DateTime>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(Array.Empty<LatestProcessMetric>());
            services.AddSingleton(mockMetricsReader.Object);

            // Remove NATS registrations (not needed in tests)
            services.RemoveAll<NatsConnection>();
            services.RemoveAll<IEventBus>();
            var hostedServices = services
                .Where(d => d.ImplementationType?.FullName?.Contains("Nats") == true ||
                            d.ImplementationType?.FullName?.Contains("NatsStream") == true)
                .ToList();
            foreach (var d in hostedServices)
                services.Remove(d);

            // Replace IEventBus with a no-op mock
            var mockEventBus = new Mock<IEventBus>();
            mockEventBus
                .Setup(x => x.PublishAsync(It.IsAny<object>(), It.IsAny<CancellationToken>()))
                .Returns(Task.CompletedTask);
            services.AddSingleton(mockEventBus.Object);

            // Ensure database is created
            var sp = services.BuildServiceProvider();
            using var scope = sp.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();
            db.Database.EnsureCreated();
        });
    }

    public HttpClient CreateAuthenticatedClient(Guid userId, string email, bool isPlatformAdmin = false)
    {
        var client = CreateClient();

        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(TestJwtSecret));
        var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, userId.ToString()),
            new(ClaimTypes.Email, email),
            new("is_platform_admin", isPlatformAdmin.ToString().ToLowerInvariant())
        };

        var token = new JwtSecurityToken(
            issuer: TestJwtIssuer,
            audience: TestJwtIssuer,
            claims: claims,
            expires: DateTime.UtcNow.AddHours(1),
            signingCredentials: credentials);

        var accessToken = new JwtSecurityTokenHandler().WriteToken(token);
        client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", accessToken);

        return client;
    }

    public Task InitializeAsync()
    {
        return Task.CompletedTask;
    }

    public new Task DisposeAsync()
    {
        _dbConnection?.Close();
        _dbConnection?.Dispose();
        return base.DisposeAsync().AsTask();
    }
}
