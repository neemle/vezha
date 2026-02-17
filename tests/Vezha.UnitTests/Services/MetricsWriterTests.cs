using Microsoft.Extensions.Configuration;
using Vezha.Infrastructure.Data;
using Xunit;

namespace Vezha.UnitTests.Services;

public class MetricsWriterTests
{
    [Fact]
    public void Constructor_WithoutConnectionString_ThrowsInvalidOperation()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>())
            .Build();

        Assert.Throws<InvalidOperationException>(() => new MetricsWriter(config));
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

        var writer = new MetricsWriter(config);
        Assert.NotNull(writer);
    }
}
