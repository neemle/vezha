using System.Text;
using System.Text.Json;
using Vezha.Domain.Interfaces;

namespace Vezha.Notifications.Services;

public class TelegramSenderService : ITelegramSender
{
    private readonly HttpClient _httpClient;
    private readonly string _botToken;
    private readonly ILogger<TelegramSenderService> _logger;

    public TelegramSenderService(IHttpClientFactory httpClientFactory, IConfiguration configuration, ILogger<TelegramSenderService> logger)
    {
        _httpClient = httpClientFactory.CreateClient("telegram");
        _botToken = configuration.GetValue("TELEGRAM_BOT_TOKEN", "")!;
        _logger = logger;
    }

    public async Task SendAsync(long chatId, string message, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(_botToken))
        {
            _logger.LogWarning("Telegram bot token not configured, skipping send");
            return;
        }

        var url = $"https://api.telegram.org/bot{_botToken}/sendMessage";
        var payload = JsonSerializer.Serialize(new { chat_id = chatId, text = message });
        var content = new StringContent(payload, Encoding.UTF8, "application/json");

        var response = await _httpClient.PostAsync(url, content, ct);
        response.EnsureSuccessStatusCode();

        _logger.LogInformation("Telegram message sent to chat {ChatId}", chatId);
    }
}
