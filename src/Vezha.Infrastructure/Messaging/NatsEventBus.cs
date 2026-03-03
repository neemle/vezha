using NATS.Client.Core;
using NATS.Client.JetStream;
using Vezha.Domain.Interfaces;

namespace Vezha.Infrastructure.Messaging;

public class NatsEventBus : IEventBus
{
    private readonly NatsJSContext _js;

    public NatsEventBus(NatsConnection connection)
    {
        _js = new NatsJSContext(connection);
    }

    public async Task PublishAsync<T>(T message, CancellationToken ct = default) where T : class
    {
        var subject = $"vezha.{typeof(T).Name}";
        var headers = new NatsHeaders
        {
            { "sent-time", DateTime.UtcNow.ToString("O") }
        };

        await _js.PublishAsync(subject, message, headers: headers, cancellationToken: ct);
    }
}
