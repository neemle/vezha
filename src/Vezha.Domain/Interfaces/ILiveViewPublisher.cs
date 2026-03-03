namespace Vezha.Domain.Interfaces;

public interface ILiveViewPublisher
{
    Task PublishSampleAsync(Guid serverId, byte[] serializedSample, CancellationToken ct = default);
    IAsyncEnumerable<byte[]> SubscribeAsync(Guid serverId, CancellationToken ct = default);
    Task<byte[]?> GetLatestSampleAsync(Guid serverId, CancellationToken ct = default);
}
