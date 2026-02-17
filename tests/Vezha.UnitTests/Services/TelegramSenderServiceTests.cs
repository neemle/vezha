using System.Net;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Moq;
using Moq.Protected;
using Vezha.Notifications.Services;
using Xunit;

namespace Vezha.UnitTests.Services;

public class TelegramSenderServiceTests
{
    [Fact]
    public async Task EmptyBotToken_SkipsSend()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["TELEGRAM_BOT_TOKEN"] = ""
            })
            .Build();

        var mockHttpFactory = new Mock<IHttpClientFactory>();
        mockHttpFactory
            .Setup(f => f.CreateClient("telegram"))
            .Returns(new HttpClient());

        var mockLogger = new Mock<ILogger<TelegramSenderService>>();

        var service = new TelegramSenderService(mockHttpFactory.Object, config, mockLogger.Object);

        // Should not throw and should log warning
        await service.SendAsync(12345, "test message");

        mockLogger.Verify(
            l => l.Log(
                LogLevel.Warning,
                It.IsAny<EventId>(),
                It.Is<It.IsAnyType>((o, t) => o.ToString()!.Contains("bot token not configured")),
                null,
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Once);
    }

    [Fact]
    public async Task ValidToken_PostsToApi()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["TELEGRAM_BOT_TOKEN"] = "123:ABC-DEF"
            })
            .Build();

        var mockHandler = new Mock<HttpMessageHandler>();
        mockHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.Is<HttpRequestMessage>(req =>
                    req.Method == HttpMethod.Post &&
                    req.RequestUri != null &&
                    req.RequestUri.ToString().Contains("123:ABC-DEF") &&
                    req.RequestUri.ToString().Contains("sendMessage")),
                ItExpr.IsAny<CancellationToken>())
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK));

        var httpClient = new HttpClient(mockHandler.Object);

        var mockHttpFactory = new Mock<IHttpClientFactory>();
        mockHttpFactory
            .Setup(f => f.CreateClient("telegram"))
            .Returns(httpClient);

        var service = new TelegramSenderService(
            mockHttpFactory.Object,
            config,
            Mock.Of<ILogger<TelegramSenderService>>());

        await service.SendAsync(12345, "Hello from Vezha!");

        mockHandler
            .Protected()
            .Verify(
                "SendAsync",
                Times.Once(),
                ItExpr.Is<HttpRequestMessage>(req =>
                    req.Method == HttpMethod.Post &&
                    req.RequestUri!.ToString() == "https://api.telegram.org/bot123:ABC-DEF/sendMessage"),
                ItExpr.IsAny<CancellationToken>());
    }
}
