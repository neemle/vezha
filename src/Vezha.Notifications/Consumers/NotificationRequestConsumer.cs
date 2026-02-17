using System.Text.Json;
using MassTransit;
using Microsoft.EntityFrameworkCore;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Vezha.Domain.Messages;

namespace Vezha.Notifications.Consumers;

public class NotificationRequestConsumer : IConsumer<NotificationRequest>
{
    private static readonly Prometheus.Counter NotificationsSentTotal = Prometheus.Metrics
        .CreateCounter("vezha_notifications_sent_total", "Total notifications sent successfully");
    private static readonly Prometheus.Counter NotificationsFailedTotal = Prometheus.Metrics
        .CreateCounter("vezha_notifications_failed_total", "Total notifications that failed to send");

    private readonly IEmailSender _emailSender;
    private readonly ITelegramSender _telegramSender;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly IPublishEndpoint _publishEndpoint;
    private readonly ILogger<NotificationRequestConsumer> _logger;

    public NotificationRequestConsumer(
        IEmailSender emailSender,
        ITelegramSender telegramSender,
        IServiceScopeFactory scopeFactory,
        IPublishEndpoint publishEndpoint,
        ILogger<NotificationRequestConsumer> logger)
    {
        _emailSender = emailSender;
        _telegramSender = telegramSender;
        _scopeFactory = scopeFactory;
        _publishEndpoint = publishEndpoint;
        _logger = logger;
    }

    public async Task Consume(ConsumeContext<NotificationRequest> context)
    {
        var msg = context.Message;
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
                            var user = await db.Users.FindAsync(new object[] { msg.UserId }, context.CancellationToken);
                            if (user is not null)
                            {
                                await _emailSender.SendAsync(user.Email, msg.Subject, msg.Body, context.CancellationToken);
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
                                await _telegramSender.SendAsync(chatId, $"{msg.Subject}\n\n{msg.Body}", context.CancellationToken);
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

        await _publishEndpoint.Publish(new NotificationResult(
            msg.NotificationId, success, error, DateTime.UtcNow), context.CancellationToken);
    }
}
