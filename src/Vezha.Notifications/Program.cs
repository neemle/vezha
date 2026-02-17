using MassTransit;
using Prometheus;
using Vezha.Domain.Interfaces;
using Vezha.Notifications.Consumers;
using Vezha.Notifications.Services;
using Vezha.Infrastructure;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddHttpClient();
builder.Services.AddSingleton<IEmailSender, EmailSenderService>();
builder.Services.AddSingleton<ITelegramSender, TelegramSenderService>();
builder.Services.AddSingleton<TelegramLinkHandler>();
builder.Services.AddHostedService<TelegramPollingService>();

builder.Services.AddVezhaInfrastructure(builder.Configuration, cfg =>
{
    cfg.AddConsumer<NotificationRequestConsumer>();
});

var app = builder.Build();

app.UseMetricServer();
app.MapControllers();

app.Run();

namespace Vezha.Notifications
{
    public partial class Program { }
}
