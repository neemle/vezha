using System.Collections.Concurrent;
using Vezha.Domain.Interfaces;

namespace Vezha.IntegrationTests.Helpers;

public class InMemorySessionLeaseService : ISessionLeaseService
{
    private readonly ConcurrentDictionary<Guid, string> _leases = new();

    public Task<bool> TryAcquireAsync(Guid serverId, string ingressInstanceId, CancellationToken ct = default)
    {
        var acquired = _leases.TryAdd(serverId, ingressInstanceId);
        return Task.FromResult(acquired);
    }

    public Task<bool> RenewAsync(Guid serverId, string ingressInstanceId, CancellationToken ct = default)
    {
        if (_leases.TryGetValue(serverId, out var owner) && owner == ingressInstanceId)
        {
            return Task.FromResult(true);
        }
        return Task.FromResult(false);
    }

    public Task ReleaseAsync(Guid serverId, string ingressInstanceId, CancellationToken ct = default)
    {
        _leases.TryRemove(new KeyValuePair<Guid, string>(serverId, ingressInstanceId));
        return Task.CompletedTask;
    }

    public Task<string?> GetOwnerAsync(Guid serverId, CancellationToken ct = default)
    {
        _leases.TryGetValue(serverId, out var owner);
        return Task.FromResult(owner);
    }

    public async IAsyncEnumerable<Guid> SubscribeEvictionsAsync(
        string ingressInstanceId,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct = default)
    {
        await Task.CompletedTask;
        yield break;
    }
}
