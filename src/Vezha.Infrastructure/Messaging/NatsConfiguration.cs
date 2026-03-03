using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using NATS.Client.Core;
using NATS.Client.JetStream;
using NATS.Client.JetStream.Models;
using NATS.Client.Serializers.Json;
using Vezha.Domain.Interfaces;

namespace Vezha.Infrastructure.Messaging;

public class NatsConsumerBuilder
{
    private readonly IServiceCollection _services;

    internal NatsConsumerBuilder(IServiceCollection services) => _services = services;

    public NatsConsumerBuilder AddConsumer<THandler>() where THandler : class
    {
        var iface = typeof(THandler).GetInterfaces()
            .First(i => i.IsGenericType && i.GetGenericTypeDefinition() == typeof(IMessageHandler<>));
        var msgType = iface.GetGenericArguments()[0];

        _services.AddScoped(typeof(THandler));

        var hostType = typeof(NatsConsumerHost<,>).MakeGenericType(msgType, typeof(THandler));
        _services.AddSingleton(typeof(IHostedService), sp =>
            ActivatorUtilities.CreateInstance(sp, hostType));

        return this;
    }
}

public static class NatsConfiguration
{
    public static IServiceCollection AddVezhaMessaging(
        this IServiceCollection services,
        IConfiguration configuration,
        Action<NatsConsumerBuilder>? configureConsumers = null)
    {
        var natsUrl = configuration.GetValue("NATS_URL", "nats://localhost:4222");

        services.AddSingleton(sp =>
        {
            var opts = new NatsOpts
            {
                Url = natsUrl,
                SerializerRegistry = NatsJsonSerializerRegistry.Default
            };
            return new NatsConnection(opts);
        });

        services.AddSingleton<IEventBus, NatsEventBus>();

        services.AddHostedService<NatsStreamInitializer>();

        if (configureConsumers is not null)
        {
            var builder = new NatsConsumerBuilder(services);
            configureConsumers(builder);
        }

        return services;
    }
}

internal class NatsStreamInitializer : BackgroundService
{
    private readonly NatsConnection _connection;
    private readonly ILogger<NatsStreamInitializer> _logger;

    public NatsStreamInitializer(NatsConnection connection, ILogger<NatsStreamInitializer> logger)
    {
        _connection = connection;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await _connection.ConnectAsync();

        var js = new NatsJSContext(_connection);
        await js.CreateStreamAsync(new StreamConfig("vezha-events", ["vezha.>"])
        {
            Retention = StreamConfigRetention.Interest,
            Storage = StreamConfigStorage.File,
            MaxAge = TimeSpan.FromHours(24)
        }, stoppingToken);

        _logger.LogInformation("NATS JetStream stream 'vezha-events' initialized");
    }
}
