using System.Net;
using MaxMind.GeoIP2;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Vezha.Domain.Interfaces;

namespace Vezha.Infrastructure.GeoIp;

public class GeoIpService : IGeoIpService, IDisposable
{
    private readonly DatabaseReader? _reader;
    private readonly ILogger<GeoIpService> _logger;

    public GeoIpService(IConfiguration configuration, ILogger<GeoIpService> logger)
    {
        _logger = logger;
        var dbPath = configuration.GetValue<string>("GEOIP_DB_PATH");
        if (!string.IsNullOrEmpty(dbPath) && File.Exists(dbPath))
        {
            _reader = new DatabaseReader(dbPath);
        }
        else
        {
            _logger.LogWarning("GeoIP database not found at {Path}, geo-blocking disabled", dbPath);
        }
    }

    public GeoIpResult? Lookup(string ipAddress)
    {
        if (_reader is null) return null;

        if (!IPAddress.TryParse(ipAddress, out var ip)) return null;

        try
        {
            if (_reader.TryCity(ip, out var response) && response is not null)
            {
                return new GeoIpResult(
                    ContinentCode: response.Continent?.Code,
                    CountryCode: response.Country?.IsoCode,
                    SubdivisionCode: response.MostSpecificSubdivision?.IsoCode,
                    City: response.City?.Name
                );
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "GeoIP lookup failed for {Ip}", ipAddress);
        }

        return null;
    }

    public void Dispose()
    {
        _reader?.Dispose();
    }
}
