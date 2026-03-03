using System.Globalization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using NATS.Client.Core;
using NATS.Client.JetStream;
using NATS.Client.JetStream.Models;
using Vezha.Domain.Interfaces;

namespace Vezha.Infrastructure.Messaging;

public class NatsConsumerHost<TMessage, THandler> : BackgroundService
    where TMessage : class
    where THandler : IMessageHandler<TMessage>
{
    private readonly NatsConnection _connection;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<NatsConsumerHost<TMessage, THandler>> _logger;
    private readonly string _subject;
    private readonly string _consumerName;

    public NatsConsumerHost(
        NatsConnection connection,
        IServiceScopeFactory scopeFactory,
        ILogger<NatsConsumerHost<TMessage, THandler>> logger)
    {
        _connection = connection;
        _scopeFactory = scopeFactory;
        _logger = logger;
        _subject = $"vezha.{typeof(TMessage).Name}";
        _consumerName = typeof(THandler).Name;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var js = new NatsJSContext(_connection);

        var consumer = await js.CreateOrUpdateConsumerAsync("vezha-events",
            new ConsumerConfig(_consumerName)
            {
                FilterSubject = _subject,
                DeliverPolicy = ConsumerConfigDeliverPolicy.New,
                AckPolicy = ConsumerConfigAckPolicy.Explicit,
                MaxDeliver = 5,
                AckWait = TimeSpan.FromSeconds(30)
            }, stoppingToken);

        _logger.LogInformation("NATS consumer {Consumer} started on {Subject}", _consumerName, _subject);

        await foreach (var msg in consumer.ConsumeAsync<TMessage>(cancellationToken: stoppingToken))
        {
            try
            {
                var sentTime = DateTime.UtcNow;
                if (msg.Headers is not null && msg.Headers.TryGetValue("sent-time", out var values))
                {
                    var raw = values.FirstOrDefault();
                    if (raw is not null)
                        DateTime.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out sentTime);
                }

                MessagingMetrics.ObserveQueueLag(sentTime, _subject);

                using var scope = _scopeFactory.CreateScope();
                var handler = scope.ServiceProvider.GetRequiredService<THandler>();
                await handler.HandleAsync(msg.Data!, sentTime, stoppingToken);
                await msg.AckAsync(cancellationToken: stoppingToken);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error processing {MessageType} in {Consumer}",
                    typeof(TMessage).Name, _consumerName);

                try { await msg.NakAsync(cancellationToken: stoppingToken); }
                catch { /* best effort */ }
            }
        }
    }
}
