using System.Text.Json;

namespace Vezha.Notifications.Services;

public class TelegramPollingService : BackgroundService
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly TelegramLinkHandler _linkHandler;
    private readonly string _botToken;
    private readonly ILogger<TelegramPollingService> _logger;

    private long _offset;

    public TelegramPollingService(
        IHttpClientFactory httpClientFactory,
        TelegramLinkHandler linkHandler,
        IConfiguration configuration,
        ILogger<TelegramPollingService> logger)
    {
        _httpClientFactory = httpClientFactory;
        _linkHandler = linkHandler;
        _botToken = configuration.GetValue("TELEGRAM_BOT_TOKEN", "")!;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (string.IsNullOrEmpty(_botToken))
        {
            _logger.LogWarning("Telegram bot token not configured, polling disabled");
            return;
        }

        // Delete any stale webhook so getUpdates works
        await DeleteWebhookAsync(stoppingToken);

        _logger.LogInformation("Telegram long-polling started");

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await PollUpdatesAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error polling Telegram updates");
                await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
            }
        }
    }

    private async Task DeleteWebhookAsync(CancellationToken ct)
    {
        var client = _httpClientFactory.CreateClient("telegram");
        var url = $"https://api.telegram.org/bot{_botToken}/deleteWebhook";
        try
        {
            await client.GetAsync(url, ct);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to delete Telegram webhook");
        }
    }

    private async Task PollUpdatesAsync(CancellationToken ct)
    {
        var client = _httpClientFactory.CreateClient("telegram");
        var url = $"https://api.telegram.org/bot{_botToken}/getUpdates?timeout=30&offset={_offset}";

        var response = await client.GetAsync(url, ct);
        response.EnsureSuccessStatusCode();

        var body = await response.Content.ReadAsStringAsync(ct);
        using var doc = JsonDocument.Parse(body);

        if (!doc.RootElement.TryGetProperty("result", out var results)) return;

        foreach (var update in results.EnumerateArray())
        {
            var updateId = update.GetProperty("update_id").GetInt64();
            _offset = updateId + 1;

            try
            {
                await _linkHandler.HandleUpdateAsync(update, ct);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error processing Telegram update {UpdateId}", updateId);
            }
        }
    }
}
