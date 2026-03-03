using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Vezha.Domain.Messages;

namespace Vezha.Notifications.Consumers;

public class NotificationRequestConsumer : IMessageHandler<NotificationRequest>
{
    private static readonly Prometheus.Counter NotificationsSentTotal = Prometheus.Metrics
        .CreateCounter("vezha_notifications_sent_total", "Total notifications sent successfully");
    private static readonly Prometheus.Counter NotificationsFailedTotal = Prometheus.Metrics
        .CreateCounter("vezha_notifications_failed_total", "Total notifications that failed to send");

    private readonly IEmailSender _emailSender;
    private readonly ITelegramSender _telegramSender;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly IEventBus _eventBus;
    private readonly ILogger<NotificationRequestConsumer> _logger;

    public NotificationRequestConsumer(
        IEmailSender emailSender,
        ITelegramSender telegramSender,
        IServiceScopeFactory scopeFactory,
        IEventBus eventBus,
        ILogger<NotificationRequestConsumer> logger)
    {
        _emailSender = emailSender;
        _telegramSender = telegramSender;
        _scopeFactory = scopeFactory;
        _eventBus = eventBus;
        _logger = logger;
    }

    public async Task HandleAsync(NotificationRequest message, DateTime sentTime, CancellationToken ct)
    {
        var msg = message;
        var success = false;
        string? error = null;

        try
        {
            if (Enum.TryParse<NotificationChannelType>(msg.ChannelType, true, out var channelType))
            {
                switch (channelType)
                {
                    case NotificationChannelType.Email:
                        using (var scope = _scopeFactory.CreateScope())
                        {
                            var db = scope.ServiceProvider.GetRequiredService<IBusinessDbContext>();
                            var emailAddress = ResolveEmailAddress(msg.ConfigJson);
                            if (emailAddress is null)
                            {
                                var user = await db.Users.FindAsync(new object[] { msg.UserId }, ct);
                                emailAddress = user?.Email;
                            }
                            if (emailAddress is not null)
                            {
                                await _emailSender.SendAsync(emailAddress, msg.Subject, msg.Body, ct);
                                success = true;
                            }
                            else
                            {
                                error = "User not found";
                            }
                        }
                        break;

                    case NotificationChannelType.Telegram:
                        if (!string.IsNullOrEmpty(msg.ConfigJson))
                        {
                            var config = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(msg.ConfigJson);
                            if (config is not null && config.TryGetValue("chat_id", out var chatIdElement))
                            {
                                var chatId = chatIdElement.GetInt64();
                                await _telegramSender.SendAsync(chatId, $"{msg.Subject}\n\n{msg.Body}", ct);
                                success = true;
                            }
                            else
                            {
                                error = "Invalid Telegram config";
                            }
                        }
                        else
                        {
                            error = "No Telegram config";
                        }
                        break;
                }
            }
        }
        catch (Exception ex)
        {
            error = ex.Message;
            _logger.LogError(ex, "Failed to send notification {NotificationId}", msg.NotificationId);
        }

        if (success)
            NotificationsSentTotal.Inc();
        else
            NotificationsFailedTotal.Inc();

        await _eventBus.PublishAsync(new NotificationResult(
            msg.NotificationId, success, error, DateTime.UtcNow), ct);
    }

    private static string? ResolveEmailAddress(string? configJson)
    {
        if (string.IsNullOrEmpty(configJson)) return null;
        try
        {
            var config = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(configJson);
            if (config is not null && config.TryGetValue("email", out var emailEl))
            {
                var email = emailEl.GetString();
                if (!string.IsNullOrWhiteSpace(email)) return email;
            }
        }
        catch (JsonException)
        {
            // Invalid JSON — fall back to user email
        }
        return null;
    }
}
