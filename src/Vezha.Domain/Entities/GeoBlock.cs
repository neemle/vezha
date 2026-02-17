using Vezha.Domain.Enums;

namespace Vezha.Domain.Entities;

public class GeoBlock
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public GeoBlockLevel Level { get; set; }
    public string Code { get; set; } = string.Empty;
    public DateTime CreatedAt { get; set; }

    public User User { get; set; } = null!;
}
