using MailKit.Net.Smtp;
using MimeKit;
using Vezha.Domain.Interfaces;

namespace Vezha.Notifications.Services;

public class EmailSenderService : IEmailSender
{
    private readonly string _smtpHost;
    private readonly int _smtpPort;
    private readonly string _smtpUser;
    private readonly string _smtpPass;
    private readonly string _fromEmail;
    private readonly ILogger<EmailSenderService> _logger;

    public EmailSenderService(IConfiguration configuration, ILogger<EmailSenderService> logger)
    {
        _smtpHost = configuration.GetValue("SMTP_HOST", "localhost")!;
        _smtpPort = configuration.GetValue("SMTP_PORT", 587);
        _smtpUser = configuration.GetValue("SMTP_USER", "")!;
        _smtpPass = configuration.GetValue("SMTP_PASS", "")!;
        _fromEmail = configuration.GetValue("SMTP_FROM", "noreply@vezha.io")!;
        _logger = logger;
    }

    public async Task SendAsync(string to, string subject, string body, CancellationToken ct = default)
    {
        var message = new MimeMessage();
        message.From.Add(MailboxAddress.Parse(_fromEmail));
        message.To.Add(MailboxAddress.Parse(to));
        message.Subject = subject;
        message.Body = new TextPart("plain") { Text = body };

        using var client = new SmtpClient();
        await client.ConnectAsync(_smtpHost, _smtpPort, MailKit.Security.SecureSocketOptions.StartTls, ct);

        if (!string.IsNullOrEmpty(_smtpUser))
            await client.AuthenticateAsync(_smtpUser, _smtpPass, ct);

        await client.SendAsync(message, ct);
        await client.DisconnectAsync(true, ct);

        _logger.LogInformation("Email sent to {To}: {Subject}", to, subject);
    }
}
