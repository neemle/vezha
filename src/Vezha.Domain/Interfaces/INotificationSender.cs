namespace Vezha.Domain.Interfaces;

public interface IEmailSender
{
    Task SendAsync(string to, string subject, string body, CancellationToken ct = default);
}

public interface ITelegramSender
{
    Task SendAsync(long chatId, string message, CancellationToken ct = default);
}
