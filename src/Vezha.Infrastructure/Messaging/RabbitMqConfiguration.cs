using MassTransit;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Vezha.Infrastructure.Messaging;

public static class RabbitMqConfiguration
{
    public static IServiceCollection AddVezhaMessaging(
        this IServiceCollection services,
        IConfiguration configuration,
        Action<IBusRegistrationConfigurator>? configureConsumers = null)
    {
        services.AddMassTransit(x =>
        {
            configureConsumers?.Invoke(x);

            x.UsingRabbitMq((context, cfg) =>
            {
                var host = configuration.GetValue("RABBITMQ_HOST", "localhost");
                var port = configuration.GetValue("RABBITMQ_PORT", 5672);
                var user = configuration.GetValue("RABBITMQ_USER", "guest");
                var pass = configuration.GetValue("RABBITMQ_PASS", "guest");
                var vhost = configuration.GetValue("RABBITMQ_VHOST", "/");

                cfg.Host(host, (ushort)port, vhost, h =>
                {
                    h.Username(user);
                    h.Password(pass);
                });

                cfg.UseMessageRetry(r => r.Intervals(
                    TimeSpan.FromSeconds(1),
                    TimeSpan.FromSeconds(5),
                    TimeSpan.FromSeconds(15)
                ));

                cfg.ConfigureEndpoints(context);
            });
        });

        return services;
    }
}
