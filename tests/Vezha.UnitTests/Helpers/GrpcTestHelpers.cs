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

    public MockAsyncStreamReader(IEnumerable<T> messages)
    {
        _messages = messages.ToList();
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

    public Task<bool> MoveNext(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _index++;
        return Task.FromResult(_index < _messages.Count);
    }
}

public class CaptureServerStreamWriter<T> : IServerStreamWriter<T> where T : class
{
    private readonly List<T> _written = new();
    private readonly object _lock = new();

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
        return Task.CompletedTask;
    }
}
