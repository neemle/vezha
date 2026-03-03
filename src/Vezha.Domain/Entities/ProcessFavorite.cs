namespace Vezha.Domain.Entities;

public class ProcessFavorite
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public Guid ClusterId { get; set; }
    public string CmdlinePattern { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public DateTime CreatedAt { get; set; }

    public User User { get; set; } = null!;
    public Cluster Cluster { get; set; } = null!;
}
