using Xunit;
using Grpc.Core;
using Vezha.Proto.V1;
using Vezha.Ingress.Services;

namespace Vezha.UnitTests;

public class GrpcWriteQueueTests
{
    // Mock IServerStreamWriter that records messages
    private class RecordingStreamWriter : IServerStreamWriter<ServerToAgent>
    {
        public List<ServerToAgent> Written { get; } = new();
        public WriteOptions? WriteOptions { get; set; }

        public Task WriteAsync(ServerToAgent message)
        {
            Written.Add(message);
            return Task.CompletedTask;
        }
    }

    [Fact]
    public async Task Messages_enqueued_are_written_in_order()
    {
        var writer = new RecordingStreamWriter();
        using var cts = new CancellationTokenSource();
        await using var queue = new GrpcWriteQueue(writer, cts.Token);

        var msg1 = new ServerToAgent();
        var msg2 = new ServerToAgent();
        var msg3 = new ServerToAgent();

        await queue.EnqueueAsync(msg1, CancellationToken.None);
        await queue.EnqueueAsync(msg2, CancellationToken.None);
        await queue.EnqueueAsync(msg3, CancellationToken.None);

        // Give the background writer a moment to drain
        await Task.Delay(200);

        Assert.Equal(3, writer.Written.Count);
        Assert.Same(msg1, writer.Written[0]);
        Assert.Same(msg2, writer.Written[1]);
        Assert.Same(msg3, writer.Written[2]);
    }

    [Fact]
    public async Task TryEnqueue_returns_true_when_queue_has_space()
    {
        var writer = new RecordingStreamWriter();
        using var cts = new CancellationTokenSource();
        await using var queue = new GrpcWriteQueue(writer, cts.Token);

        var message = new ServerToAgent();
        bool result = queue.TryEnqueue(message);

        Assert.True(result);
    }

    [Fact]
    public async Task DisposeAsync_stops_the_writer_task()
    {
        var writer = new RecordingStreamWriter();
        using var cts = new CancellationTokenSource();
        var queue = new GrpcWriteQueue(writer, cts.Token);

        var msg = new ServerToAgent();
        await queue.EnqueueAsync(msg, CancellationToken.None);

        // Dispose should complete without hanging
        await queue.DisposeAsync();

        // After dispose, TryEnqueue should return false since the channel is completed
        bool result = queue.TryEnqueue(new ServerToAgent());
        Assert.False(result);
    }

    [Fact]
    public async Task Multiple_concurrent_enqueues_complete_without_error()
    {
        var writer = new RecordingStreamWriter();
        using var cts = new CancellationTokenSource();
        await using var queue = new GrpcWriteQueue(writer, cts.Token);

        const int messageCount = 100;
        var tasks = new List<Task>();

        for (int i = 0; i < messageCount; i++)
        {
            var msg = new ServerToAgent();
            tasks.Add(queue.EnqueueAsync(msg, CancellationToken.None).AsTask());
        }

        // All enqueue operations should complete without throwing
        await Task.WhenAll(tasks);

        // Give the background writer a moment to drain
        await Task.Delay(500);

        Assert.Equal(messageCount, writer.Written.Count);
    }
}
