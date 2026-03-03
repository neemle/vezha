using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using NATS.Client.Core;
using Vezha.Domain.Interfaces;
using Xunit;

namespace Vezha.UnitTests.Services;

public class NatsConfigurationTests
{
    [Fact]
    public void AddVezhaMessaging_RegistersEventBus()
    {
        var services = new ServiceCollection();
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["NATS_URL"] = "nats://localhost:4222"
            })
            .Build();

        Vezha.Infrastructure.Messaging.NatsConfiguration.AddVezhaMessaging(services, config);

        Assert.Contains(services, s => s.ServiceType == typeof(IEventBus));
    }

    [Fact]
    public void AddVezhaMessaging_RegistersNatsConnection()
    {
        var services = new ServiceCollection();
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["NATS_URL"] = "nats://localhost:4222"
            })
            .Build();

        Vezha.Infrastructure.Messaging.NatsConfiguration.AddVezhaMessaging(services, config);

        Assert.Contains(services, s => s.ServiceType == typeof(NatsConnection));
    }

    [Fact]
    public void AddVezhaMessaging_WithCustomConsumers_InvokesCallback()
    {
        var services = new ServiceCollection();
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>())
            .Build();

        var callbackInvoked = false;
        Vezha.Infrastructure.Messaging.NatsConfiguration.AddVezhaMessaging(services, config, cfg =>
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

        var result = Vezha.Infrastructure.Messaging.NatsConfiguration.AddVezhaMessaging(services, config);

        Assert.Same(services, result);
    }
}
