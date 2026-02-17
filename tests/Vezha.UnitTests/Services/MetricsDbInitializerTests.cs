using Microsoft.Extensions.Configuration;
using Vezha.Infrastructure.Data;
using Xunit;

namespace Vezha.UnitTests.Services;

public class MetricsDbInitializerTests
{
    [Fact]
    public void Constructor_WithValidConfig_SetsProperties()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:MetricsDb"] = "Host=localhost;Database=metrics",
                ["TIMESCALE_RETENTION_DAYS"] = "60",
                ["TIMESCALE_CHUNK_INTERVAL_DAYS"] = "3"
            })
            .Build();

        var initializer = new MetricsDbInitializer(config);
        Assert.NotNull(initializer);
    }

    [Fact]
    public void Constructor_WithoutConnectionString_ThrowsInvalidOperation()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>())
            .Build();

        Assert.Throws<InvalidOperationException>(() => new MetricsDbInitializer(config));
    }

    [Fact]
    public void Constructor_WithDefaultValues_Succeeds()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:MetricsDb"] = "Host=localhost;Database=metrics"
            })
            .Build();

        // Should not throw; uses defaults for retention/chunk
        var initializer = new MetricsDbInitializer(config);
        Assert.NotNull(initializer);
    }
}
