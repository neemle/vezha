using Vezha.Domain.Enums;

namespace Vezha.Domain.Entities;

public class GeoBlock
{
    public Guid Id { get; set; }
    public Guid CustomerId { get; set; }
    public GeoBlockLevel Level { get; set; }
    public string Code { get; set; } = string.Empty;
    public DateTime CreatedAt { get; set; }

    public Customer Customer { get; set; } = null!;
}
