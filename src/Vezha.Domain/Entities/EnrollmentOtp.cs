using Vezha.Domain.Enums;

namespace Vezha.Domain.Entities;

public class EnrollmentOtp
{
    public Guid Id { get; set; }
    public Guid ClusterId { get; set; }
    public Guid? ServerId { get; set; }
    public string OtpHash { get; set; } = string.Empty;
    public OtpType Type { get; set; }
    public DateTime ExpiresAt { get; set; }
    public DateTime? UsedAt { get; set; }

    public Cluster Cluster { get; set; } = null!;
    public Server? Server { get; set; }
}
