using Vezha.Domain.Enums;

namespace Vezha.Domain.Entities;

public class License
{
    public Guid Id { get; set; }
    public Guid CustomerId { get; set; }
    public LicenseLevel Level { get; set; }
    public DateOnly StartDate { get; set; }
    public int DurationMonths { get; set; }
    public DateOnly EndDate { get; set; }
    public DateTime? PausedAt { get; set; }
    public string? PauseReason { get; set; }
    public DateTime? CancelledAt { get; set; }
    public CancelLicenseReason? CancelReason { get; set; }
    public string? CancelComment { get; set; }
    public DateTime? DeletedAt { get; set; }
    public Guid CreatedByUserId { get; set; }
    public DateTime CreatedAt { get; set; }

    public bool IsActive =>
        PausedAt is null
        && CancelledAt is null
        && DeletedAt is null
        && DateOnly.FromDateTime(DateTime.UtcNow) >= StartDate
        && DateOnly.FromDateTime(DateTime.UtcNow) <= EndDate;

    public Customer Customer { get; set; } = null!;
    public User CreatedBy { get; set; } = null!;
    public ICollection<ServerLicenseAssignment> Assignments { get; set; } = new List<ServerLicenseAssignment>();
}
