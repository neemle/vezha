using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Moq;
using Vezha.Notifications.Services;
using Xunit;

namespace Vezha.UnitTests.Services;

public class EmailSenderServiceTests
{
    [Fact]
    public void Constructor_DefaultConfig_ParsesDefaults()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>())
            .Build();

        // Should use defaults without throwing
        var service = new EmailSenderService(config, Mock.Of<ILogger<EmailSenderService>>());
        Assert.NotNull(service);
    }

    [Fact]
    public void Constructor_CustomConfig_ParsesValues()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["SMTP_HOST"] = "mail.example.com",
                ["SMTP_PORT"] = "465",
                ["SMTP_USER"] = "user@example.com",
                ["SMTP_PASS"] = "secret",
                ["SMTP_FROM"] = "alerts@example.com"
            })
            .Build();

        var service = new EmailSenderService(config, Mock.Of<ILogger<EmailSenderService>>());
        Assert.NotNull(service);
    }
}
