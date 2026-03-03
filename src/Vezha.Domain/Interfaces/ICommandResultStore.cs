namespace Vezha.Domain.Interfaces;

public interface ICommandResultStore
{
    Task StoreAsync(string commandId, byte[] serializedResult, CancellationToken ct = default);
    Task<byte[]?> GetAsync(string commandId, CancellationToken ct = default);
    Task<byte[]?> WaitAsync(string commandId, TimeSpan timeout, CancellationToken ct = default);
}
