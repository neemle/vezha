using MassTransit;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Vezha.UnitTests.Services;

public class RabbitMqConfigurationTests
{
    [Fact]
    public void AddVezhaMessaging_RegistersMassTransit()
    {
        var services = new ServiceCollection();
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["RABBITMQ_HOST"] = "localhost",
                ["RABBITMQ_PORT"] = "5672",
                ["RABBITMQ_USER"] = "guest",
                ["RABBITMQ_PASS"] = "guest",
                ["RABBITMQ_VHOST"] = "/"
            })
            .Build();

        Vezha.Infrastructure.Messaging.RabbitMqConfiguration.AddVezhaMessaging(services, config);

        Assert.Contains(services, s => s.ServiceType == typeof(IBusControl) ||
                                       s.ServiceType == typeof(IBus));
    }

    [Fact]
    public void AddVezhaMessaging_WithCustomConsumers_InvokesCallback()
    {
        var services = new ServiceCollection();
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>())
            .Build();

        var callbackInvoked = false;
        Vezha.Infrastructure.Messaging.RabbitMqConfiguration.AddVezhaMessaging(services, config, cfg =>
        {
            callbackInvoked = true;
        });

        Assert.True(callbackInvoked);
    }

    [Fact]
    public void AddVezhaMessaging_ReturnsServiceCollection()
    {
        var services = new ServiceCollection();
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>())
            .Build();

        var result = Vezha.Infrastructure.Messaging.RabbitMqConfiguration.AddVezhaMessaging(services, config);

        Assert.Same(services, result);
    }
}
