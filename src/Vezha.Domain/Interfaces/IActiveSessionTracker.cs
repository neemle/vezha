namespace Vezha.Domain.Interfaces;

public interface IActiveSessionTracker
{
    Task TrackStartAsync(string sessionType, string sessionId, CancellationToken ct = default);
    Task TrackEndAsync(string sessionType, string sessionId, CancellationToken ct = default);
    Task<long> GetActiveCountAsync(string sessionType, CancellationToken ct = default);
}
