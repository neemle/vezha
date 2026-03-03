namespace Vezha.Domain.Interfaces;

public interface ISessionLeaseService
{
    Task<bool> TryAcquireAsync(Guid serverId, string ingressInstanceId, CancellationToken ct = default);
    Task<bool> RenewAsync(Guid serverId, string ingressInstanceId, CancellationToken ct = default);
    Task ReleaseAsync(Guid serverId, string ingressInstanceId, CancellationToken ct = default);
    Task<string?> GetOwnerAsync(Guid serverId, CancellationToken ct = default);
    IAsyncEnumerable<Guid> SubscribeEvictionsAsync(string ingressInstanceId, CancellationToken ct = default);
}
