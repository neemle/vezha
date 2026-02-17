namespace Vezha.Domain.Interfaces;

public interface IRemoteSessionPublisher
{
    Task PublishToClientAsync(Guid serverId, string sessionId, string sessionType, byte[] data, CancellationToken ct = default);
    IAsyncEnumerable<byte[]> SubscribeToClientAsync(Guid serverId, string sessionId, string sessionType, CancellationToken ct = default);
    Task PublishToAgentAsync(Guid serverId, string sessionId, string sessionType, byte[] data, CancellationToken ct = default);
    IAsyncEnumerable<byte[]> SubscribeToAgentAsync(Guid serverId, string sessionId, string sessionType, CancellationToken ct = default);
}
