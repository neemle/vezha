using Vezha.Domain.Enums;

namespace Vezha.Domain.Entities;

public class Customer
{
    public const int GracePeriodDays = 30;

    public Guid Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public LicenseLevel LicenseLevel { get; set; }
    public DateTime? LicenseExpiresAt { get; set; }
    public bool PlatformPaused { get; set; }
    public DateTime CreatedAt { get; set; }

    public bool IsInGracePeriod =>
        CreatedAt.AddDays(GracePeriodDays) > DateTime.UtcNow;

    public LicenseLevel EffectiveLicenseLevel =>
        IsInGracePeriod ? LicenseLevel.Total : LicenseLevel;

    public ICollection<User> Users { get; set; } = new List<User>();
    public ICollection<GeoBlock> GeoBlocks { get; set; } = new List<GeoBlock>();
}
