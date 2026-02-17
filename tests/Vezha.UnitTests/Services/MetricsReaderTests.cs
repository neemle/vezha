using Microsoft.Extensions.Configuration;
using Vezha.Infrastructure.Data;
using Xunit;

namespace Vezha.UnitTests.Services;

public class MetricsReaderTests
{
    [Fact]
    public void Constructor_WithoutConnectionString_ThrowsInvalidOperation()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>())
            .Build();

        Assert.Throws<InvalidOperationException>(() => new MetricsReader(config));
    }

    [Fact]
    public void Constructor_WithConnectionString_Succeeds()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:MetricsDb"] = "Host=localhost;Database=test"
            })
            .Build();

        var reader = new MetricsReader(config);
        Assert.NotNull(reader);
    }

    [Fact]
    public async Task GetLatestHostMetrics_EmptyServerIds_ReturnsEmptyList()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:MetricsDb"] = "Host=localhost;Database=test"
            })
            .Build();

        var reader = new MetricsReader(config);
        var result = await reader.GetLatestHostMetricsAsync(Enumerable.Empty<Guid>());

        Assert.NotNull(result);
        Assert.Empty(result);
    }

    [Fact]
    public async Task GetLatestProcessMetrics_EmptyServerIds_ReturnsEmptyList()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:MetricsDb"] = "Host=localhost;Database=test"
            })
            .Build();

        var reader = new MetricsReader(config);
        var result = await reader.GetLatestProcessMetricsAsync(Enumerable.Empty<Guid>());

        Assert.NotNull(result);
        Assert.Empty(result);
    }
}
