using Grpc.Core;

namespace Vezha.UnitTests.Helpers;

public static class GrpcTestHelpers
{
    public static ServerCallContext CreateMockServerCallContext(
        CancellationToken cancellationToken = default,
        string peer = "127.0.0.1")
    {
        return new TestServerCallContext(cancellationToken, peer);
    }
}

public sealed class TestServerCallContext : ServerCallContext
{
    private readonly CancellationToken _cancellationToken;
    private readonly string _peer;
    private readonly Metadata _requestHeaders = new();
    private readonly Metadata _responseTrailers = new();

    public TestServerCallContext(CancellationToken cancellationToken = default, string peer = "127.0.0.1")
    {
        _cancellationToken = cancellationToken;
        _peer = peer;
    }

    protected override string MethodCore => "TestMethod";
    protected override string HostCore => "localhost";
    protected override string PeerCore => _peer;
    protected override DateTime DeadlineCore => DateTime.UtcNow.AddMinutes(5);
    protected override Metadata RequestHeadersCore => _requestHeaders;
    protected override CancellationToken CancellationTokenCore => _cancellationToken;
    protected override Metadata ResponseTrailersCore => _responseTrailers;
    protected override Status StatusCore { get; set; } = Status.DefaultSuccess;
    protected override WriteOptions? WriteOptionsCore { get; set; }
    protected override AuthContext AuthContextCore => new AuthContext(null, new Dictionary<string, List<AuthProperty>>());

    protected override ContextPropagationToken CreatePropagationTokenCore(ContextPropagationOptions? options) =>
        throw new NotImplementedException();

    protected override Task WriteResponseHeadersAsyncCore(Metadata responseHeaders) =>
        Task.CompletedTask;
}

public class MockAsyncStreamReader<T> : IAsyncStreamReader<T> where T : class
{
    private readonly IReadOnlyList<T> _messages;
    private int _index = -1;
    private readonly int _endDelayMs;

    public MockAsyncStreamReader(IEnumerable<T> messages, int endDelayMs = 50)
    {
        _messages = messages.ToList();
        _endDelayMs = endDelayMs;
    }

    public T Current
    {
        get
        {
            if (_index < 0 || _index >= _messages.Count)
                throw new InvalidOperationException("No current element");
            return _messages[_index];
        }
    }

    public async Task<bool> MoveNext(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _index++;
        var hasMore = _index < _messages.Count;
        if (!hasMore && _endDelayMs > 0)
            await Task.Delay(_endDelayMs, cancellationToken).ConfigureAwait(false);
        return hasMore;
    }
}

public class CaptureServerStreamWriter<T> : IServerStreamWriter<T> where T : class
{
    private readonly List<T> _written = new();
    private readonly object _lock = new();
    private readonly SemaphoreSlim _signal = new(0);

    public WriteOptions? WriteOptions { get; set; }

    public IReadOnlyList<T> Written
    {
        get
        {
            lock (_lock)
            {
                return _written.ToList();
            }
        }
    }

    public Task WriteAsync(T message)
    {
        lock (_lock)
        {
            _written.Add(message);
        }
        _signal.Release();
        return Task.CompletedTask;
    }

    /// <summary>
    /// Waits until at least <paramref name="count"/> messages have
    /// been written, or the timeout expires.
    /// </summary>
    public async Task WaitForCountAsync(int count, int timeoutMs = 2000)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (Written.Count < count && DateTime.UtcNow < deadline)
        {
            var remaining = (int)(deadline - DateTime.UtcNow).TotalMilliseconds;
            if (remaining <= 0) break;
            await _signal.WaitAsync(Math.Min(remaining, 50));
        }
    }
}
