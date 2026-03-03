using Amazon.S3;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using StackExchange.Redis;
using Vezha.Domain.Interfaces;
using Vezha.Infrastructure.Certificate;
using Vezha.Infrastructure.Data;
using Vezha.Infrastructure.GeoIp;
using Vezha.Infrastructure.Messaging;
using Vezha.Infrastructure.Redis;
using Vezha.Infrastructure.Services;
using Vezha.Infrastructure.Storage;

namespace Vezha.Infrastructure;

public static class DependencyInjection
{
    public static IServiceCollection AddVezhaInfrastructure(
        this IServiceCollection services,
        IConfiguration configuration,
        Action<Vezha.Infrastructure.Messaging.NatsConsumerBuilder>? configureConsumers = null)
    {
        // Business DB
        services.AddDbContext<BusinessDbContext>(options =>
            options.UseNpgsql(configuration.GetConnectionString("BusinessDb"))
                .ConfigureWarnings(w => w.Ignore(
                    Microsoft.EntityFrameworkCore.Diagnostics.RelationalEventId.PendingModelChangesWarning)));
        services.AddScoped<IBusinessDbContext>(sp => sp.GetRequiredService<BusinessDbContext>());

        // Metrics DB
        services.AddDbContext<MetricsDbContext>(options =>
            options.UseNpgsql(configuration.GetConnectionString("MetricsDb")));
        services.AddSingleton<MetricsDbInitializer>();
        services.AddSingleton<IMetricsWriter, MetricsWriter>();
        services.AddSingleton<IMetricsReader, MetricsReader>();

        // Redis
        var redisConnection = configuration.GetValue("REDIS_CONNECTION", "localhost:6379");
        services.AddSingleton<IConnectionMultiplexer>(sp => ConnectionMultiplexer.Connect(redisConnection!));
        services.AddSingleton<ISessionLeaseService, SessionLeaseService>();
        services.AddSingleton<IAlertWindowService, AlertWindowService>();
        services.AddSingleton<IConfigCacheService, ConfigCacheService>();
        services.AddSingleton<ILiveViewPublisher, RedisLiveViewPublisher>();
        services.AddSingleton<IRemoteSessionPublisher, RedisRemoteSessionPublisher>();
        services.AddSingleton<ICommandPublisher, RedisCommandPublisher>();
        services.AddSingleton<IActiveSessionTracker, ActiveSessionTracker>();
        services.AddSingleton<ICommandResultStore, RedisCommandResultStore>();

        // NATS messaging
        services.AddVezhaMessaging(configuration, configureConsumers);

        // S3
        services.AddSingleton<IAmazonS3>(sp =>
        {
            var endpoint = configuration.GetValue("S3_ENDPOINT", "http://localhost:9000");
            var accessKey = configuration.GetValue("S3_ACCESS_KEY", "minioadmin");
            var secretKey = configuration.GetValue("S3_SECRET_KEY", "minioadmin");

            var config = new AmazonS3Config
            {
                ServiceURL = endpoint,
                ForcePathStyle = true
            };

            return new AmazonS3Client(accessKey, secretKey, config);
        });
        services.AddSingleton<IAuditExportStorage, S3AuditExporter>();

        // GeoIP
        services.AddSingleton<IGeoIpService, GeoIpService>();

        // Certificate Authority
        services.AddSingleton<ICertificateAuthority, BouncyCastleCertificateAuthority>();

        // Audit
        services.AddScoped<IAuditService, AuditService>();

        return services;
    }

    public static async Task InitializeDatabasesAsync(this IServiceProvider services)
    {
        var logger = services.GetRequiredService<ILoggerFactory>().CreateLogger("DatabaseInit");

        // Apply EF Core migrations for BusinessDb
        using (var scope = services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();
            logger.LogInformation("Applying BusinessDb migrations...");
            await db.Database.MigrateAsync();
            logger.LogInformation("BusinessDb migrations applied");
        }

        // Initialize TimescaleDB hypertables
        var metricsInit = services.GetRequiredService<MetricsDbInitializer>();
        logger.LogInformation("Initializing MetricsDb...");
        await metricsInit.InitializeAsync();
        logger.LogInformation("MetricsDb initialized");
    }
}
