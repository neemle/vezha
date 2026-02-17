namespace Vezha.Domain.Interfaces;

public interface ICommandPublisher
{
    Task PublishCommandAsync(Guid serverId, byte[] serializedCommand, CancellationToken ct = default);
    IAsyncEnumerable<byte[]> SubscribeCommandsAsync(Guid serverId, CancellationToken ct = default);
}
