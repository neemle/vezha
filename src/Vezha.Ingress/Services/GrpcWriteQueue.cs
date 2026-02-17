using System.Threading.Channels;
using Grpc.Core;
using Vezha.Proto.V1;

namespace Vezha.Ingress.Services;

public sealed class GrpcWriteQueue : IAsyncDisposable
{
    private readonly Channel<ServerToAgent> _channel;
    private readonly Task _writerTask;
    private readonly CancellationTokenSource _cts;

    public GrpcWriteQueue(IServerStreamWriter<ServerToAgent> stream, CancellationToken externalCt)
    {
        _channel = Channel.CreateBounded<ServerToAgent>(new BoundedChannelOptions(512)
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true
        });
        _cts = CancellationTokenSource.CreateLinkedTokenSource(externalCt);

        _writerTask = Task.Run(async () =>
        {
            try
            {
                await foreach (var msg in _channel.Reader.ReadAllAsync(_cts.Token))
                {
                    await stream.WriteAsync(msg);
                }
            }
            catch (OperationCanceledException) { }
            catch (RpcException) { }
        }, _cts.Token);
    }

    public ValueTask EnqueueAsync(ServerToAgent message, CancellationToken ct = default)
    {
        return _channel.Writer.WriteAsync(message, ct);
    }

    public bool TryEnqueue(ServerToAgent message)
    {
        return _channel.Writer.TryWrite(message);
    }

    public async ValueTask DisposeAsync()
    {
        _channel.Writer.TryComplete();
        _cts.Cancel();
        try { await _writerTask; } catch { }
        _cts.Dispose();
    }
}
