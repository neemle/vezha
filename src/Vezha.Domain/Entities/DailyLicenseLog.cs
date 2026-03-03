using Vezha.Domain.Enums;

namespace Vezha.Domain.Entities;

public class DailyLicenseLog
{
    public Guid Id { get; set; }
    public Guid ServerId { get; set; }
    public Guid? LicenseId { get; set; }
    public DateOnly Date { get; set; }
    public LicenseLevel Level { get; set; }

    public Server Server { get; set; } = null!;
    public License? License { get; set; }
}
