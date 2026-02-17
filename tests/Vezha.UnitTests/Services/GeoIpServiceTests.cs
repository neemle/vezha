using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Moq;
using Vezha.Infrastructure.GeoIp;
using Xunit;

namespace Vezha.UnitTests.Services;

public class GeoIpServiceTests
{
    [Fact]
    public void Lookup_WithNoDatabase_ReturnsNull()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["GEOIP_DB_PATH"] = ""
            })
            .Build();

        var logger = new Mock<ILogger<GeoIpService>>();
        var service = new GeoIpService(config, logger.Object);

        var result = service.Lookup("1.2.3.4");

        Assert.Null(result);
    }

    [Fact]
    public void Lookup_WithNonExistentPath_ReturnsNull()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["GEOIP_DB_PATH"] = "/nonexistent/path/GeoLite2-City.mmdb"
            })
            .Build();

        var logger = new Mock<ILogger<GeoIpService>>();
        var service = new GeoIpService(config, logger.Object);

        var result = service.Lookup("1.2.3.4");

        Assert.Null(result);
    }

    [Fact]
    public void GeoIpResult_Record_StoresValues()
    {
        var result = new Vezha.Domain.Interfaces.GeoIpResult("EU", "UA", "30", "Kyiv");

        Assert.Equal("EU", result.ContinentCode);
        Assert.Equal("UA", result.CountryCode);
        Assert.Equal("30", result.SubdivisionCode);
        Assert.Equal("Kyiv", result.City);
    }

    [Fact]
    public void GeoIpResult_WithNullFields()
    {
        var result = new Vezha.Domain.Interfaces.GeoIpResult("NA", "US", null, null);

        Assert.Equal("NA", result.ContinentCode);
        Assert.Equal("US", result.CountryCode);
        Assert.Null(result.SubdivisionCode);
        Assert.Null(result.City);
    }
}
