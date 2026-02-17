using System.Collections.Concurrent;
using Vezha.Domain.Interfaces;
using Vezha.Proto.V1;

namespace Vezha.Ingress.Services;

public class LiveViewBuffer
{
    private readonly ConcurrentDictionary<Guid, ServerBuffer> _buffers = new();
    private readonly int _bufferMinutes;
    private readonly ILiveViewPublisher? _liveViewPublisher;

    public LiveViewBuffer(IConfiguration configuration, ILiveViewPublisher? liveViewPublisher = null)
    {
        _bufferMinutes = configuration.GetValue("LIVEVIEW_BUFFER_MINUTES", 10);
        _liveViewPublisher = liveViewPublisher;
    }

    public void AddSample(Guid serverId, TelemetrySample sample)
    {
        var buffer = _buffers.GetOrAdd(serverId, _ => new ServerBuffer(_bufferMinutes));
        buffer.Add(sample);

        // Publish to Redis for LiveView subscribers
        if (_liveViewPublisher is not null)
        {
            var bytes = Google.Protobuf.MessageExtensions.ToByteArray(sample);
            _ = _liveViewPublisher.PublishSampleAsync(serverId, bytes);
        }
    }

    public IReadOnlyList<TelemetrySample> GetSamples(Guid serverId, DateTime? since = null)
    {
        if (!_buffers.TryGetValue(serverId, out var buffer))
            return Array.Empty<TelemetrySample>();

        return buffer.GetSamples(since);
    }

    public void RemoveServer(Guid serverId)
    {
        _buffers.TryRemove(serverId, out _);
    }

    private class ServerBuffer
    {
        private readonly object _lock = new();
        private readonly List<TelemetrySample> _samples = new();
        private readonly int _bufferMinutes;

        public ServerBuffer(int bufferMinutes)
        {
            _bufferMinutes = bufferMinutes;
        }

        public void Add(TelemetrySample sample)
        {
            lock (_lock)
            {
                _samples.Add(sample);

                var cutoff = DateTime.UtcNow.AddMinutes(-_bufferMinutes);
                _samples.RemoveAll(s =>
                    s.Timestamp != null && s.Timestamp.ToDateTime() < cutoff);
            }
        }

        public IReadOnlyList<TelemetrySample> GetSamples(DateTime? since)
        {
            lock (_lock)
            {
                if (since is null) return _samples.ToList();
                return _samples
                    .Where(s => s.Timestamp != null && s.Timestamp.ToDateTime() >= since.Value)
                    .ToList();
            }
        }
    }
}
