using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;

namespace Vezha.Notifications.Services;

public class TelegramLinkHandler
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<TelegramLinkHandler> _logger;

    public TelegramLinkHandler(IServiceScopeFactory scopeFactory, ILogger<TelegramLinkHandler> logger)
    {
        _scopeFactory = scopeFactory;
        _logger = logger;
    }

    /// <summary>
    /// Processes a Telegram update JSON element, handling /link commands.
    /// Returns true if a link was successfully processed.
    /// </summary>
    public async Task<bool> HandleUpdateAsync(JsonElement update, CancellationToken ct)
    {
        if (!update.TryGetProperty("message", out var message)) return false;
        if (!message.TryGetProperty("text", out var textProp)) return false;
        if (!message.TryGetProperty("chat", out var chat)) return false;

        var text = textProp.GetString();
        var chatId = chat.GetProperty("id").GetInt64();

        if (text is null || !text.StartsWith("/link ")) return false;

        var token = text[6..].Trim();

        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<IBusinessDbContext>();

        var linkToken = await db.TelegramLinkTokens
            .FirstOrDefaultAsync(t => t.Token == token && t.UsedAt == null && t.ExpiresAt > DateTime.UtcNow, ct);

        if (linkToken is null)
        {
            _logger.LogWarning("Invalid telegram link token from chat {ChatId}", chatId);
            return false;
        }

        linkToken.UsedAt = DateTime.UtcNow;

        // Find or create telegram notification channel
        var existing = await db.NotificationChannels
            .FirstOrDefaultAsync(c => c.UserId == linkToken.UserId && c.Type == NotificationChannelType.Telegram, ct);

        if (existing is not null)
        {
            existing.ConfigJson = JsonSerializer.Serialize(new { chat_id = chatId });
            existing.Verified = true;
        }
        else
        {
            db.NotificationChannels.Add(new Domain.Entities.NotificationChannel
            {
                Id = Guid.NewGuid(),
                UserId = linkToken.UserId,
                Type = NotificationChannelType.Telegram,
                ConfigJson = JsonSerializer.Serialize(new { chat_id = chatId }),
                Verified = true
            });
        }

        await db.SaveChangesAsync(ct);
        _logger.LogInformation("Telegram linked for user {UserId} to chat {ChatId}", linkToken.UserId, chatId);
        return true;
    }
}
