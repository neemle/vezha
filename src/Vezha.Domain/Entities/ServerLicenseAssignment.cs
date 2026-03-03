namespace Vezha.Domain.Entities;

public class ServerLicenseAssignment
{
    public Guid Id { get; set; }
    public Guid ServerId { get; set; }
    public Guid LicenseId { get; set; }
    public DateOnly ActivatesAt { get; set; }
    public DateOnly? DeactivatedAt { get; set; }
    public bool IsPending { get; set; }

    public Server Server { get; set; } = null!;
    public License License { get; set; } = null!;
}
