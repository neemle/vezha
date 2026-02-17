namespace Vezha.Domain.Entities;

public class ServerCertificate
{
    public Guid Id { get; set; }
    public Guid ServerId { get; set; }
    public string Serial { get; set; } = string.Empty;
    public DateTime NotBefore { get; set; }
    public DateTime NotAfter { get; set; }
    public DateTime? RevokedAt { get; set; }

    public Server Server { get; set; } = null!;
}
