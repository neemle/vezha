using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Vezha.Domain.Interfaces;
using Vezha.Infrastructure;
using Xunit;

namespace Vezha.UnitTests.Services;

public class DependencyInjectionTests
{
    [Fact]
    public void AddVezhaInfrastructure_RegistersBusinessDbContext()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:BusinessDb"] = "Host=localhost;Database=test",
                ["ConnectionStrings:MetricsDb"] = "Host=localhost;Database=metrics",
                ["REDIS_CONNECTION"] = "localhost:6379",
                ["NATS_URL"] = "nats://localhost:4222"
            })
            .Build();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddVezhaInfrastructure(config);

        // Verify that IBusinessDbContext is registered
        var descriptor = services.FirstOrDefault(d => d.ServiceType == typeof(IBusinessDbContext));
        Assert.NotNull(descriptor);
        Assert.Equal(ServiceLifetime.Scoped, descriptor.Lifetime);
    }

    [Fact]
    public void AddVezhaInfrastructure_RegistersMetricsServices()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:BusinessDb"] = "Host=localhost;Database=test",
                ["ConnectionStrings:MetricsDb"] = "Host=localhost;Database=metrics",
                ["REDIS_CONNECTION"] = "localhost:6379",
                ["NATS_URL"] = "nats://localhost:4222"
            })
            .Build();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddVezhaInfrastructure(config);

        var writerDescriptor = services.FirstOrDefault(d => d.ServiceType == typeof(IMetricsWriter));
        Assert.NotNull(writerDescriptor);
        Assert.Equal(ServiceLifetime.Singleton, writerDescriptor.Lifetime);

        var readerDescriptor = services.FirstOrDefault(d => d.ServiceType == typeof(IMetricsReader));
        Assert.NotNull(readerDescriptor);
        Assert.Equal(ServiceLifetime.Singleton, readerDescriptor.Lifetime);
    }

    [Fact]
    public void AddVezhaInfrastructure_RegistersRedisAndCoreServices()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:BusinessDb"] = "Host=localhost;Database=test",
                ["ConnectionStrings:MetricsDb"] = "Host=localhost;Database=metrics",
                ["REDIS_CONNECTION"] = "localhost:6379",
                ["NATS_URL"] = "nats://localhost:4222"
            })
            .Build();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddVezhaInfrastructure(config);

        // Session lease
        var sessionLeaseDescriptor = services.FirstOrDefault(d => d.ServiceType == typeof(ISessionLeaseService));
        Assert.NotNull(sessionLeaseDescriptor);
        Assert.Equal(ServiceLifetime.Singleton, sessionLeaseDescriptor.Lifetime);

        // Alert window service
        var windowDescriptor = services.FirstOrDefault(d => d.ServiceType == typeof(IAlertWindowService));
        Assert.NotNull(windowDescriptor);
        Assert.Equal(ServiceLifetime.Singleton, windowDescriptor.Lifetime);

        // Config cache
        var cacheDescriptor = services.FirstOrDefault(d => d.ServiceType == typeof(IConfigCacheService));
        Assert.NotNull(cacheDescriptor);
        Assert.Equal(ServiceLifetime.Singleton, cacheDescriptor.Lifetime);

        // Live view publisher
        var liveViewDescriptor = services.FirstOrDefault(d => d.ServiceType == typeof(ILiveViewPublisher));
        Assert.NotNull(liveViewDescriptor);
        Assert.Equal(ServiceLifetime.Singleton, liveViewDescriptor.Lifetime);

        // Audit export storage
        var auditDescriptor = services.FirstOrDefault(d => d.ServiceType == typeof(IAuditExportStorage));
        Assert.NotNull(auditDescriptor);
        Assert.Equal(ServiceLifetime.Singleton, auditDescriptor.Lifetime);

        // GeoIP
        var geoDescriptor = services.FirstOrDefault(d => d.ServiceType == typeof(IGeoIpService));
        Assert.NotNull(geoDescriptor);
        Assert.Equal(ServiceLifetime.Singleton, geoDescriptor.Lifetime);

        // Certificate Authority
        var caDescriptor = services.FirstOrDefault(d => d.ServiceType == typeof(ICertificateAuthority));
        Assert.NotNull(caDescriptor);
        Assert.Equal(ServiceLifetime.Singleton, caDescriptor.Lifetime);

        // Audit service
        var auditServiceDescriptor = services.FirstOrDefault(d => d.ServiceType == typeof(IAuditService));
        Assert.NotNull(auditServiceDescriptor);
        Assert.Equal(ServiceLifetime.Scoped, auditServiceDescriptor.Lifetime);
    }
}
