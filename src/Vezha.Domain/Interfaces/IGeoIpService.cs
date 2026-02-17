namespace Vezha.Domain.Interfaces;

public record GeoIpResult(
    string? ContinentCode,
    string? CountryCode,
    string? SubdivisionCode,
    string? City
);

public interface IGeoIpService
{
    GeoIpResult? Lookup(string ipAddress);
}
