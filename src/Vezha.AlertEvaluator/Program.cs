using Prometheus;
using Vezha.AlertEvaluator.Consumers;
using Vezha.AlertEvaluator.Services;
using Vezha.Infrastructure;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddSingleton<AlertEvaluationService>();
builder.Services.AddHostedService<OfflineDetectionService>();
builder.Services.AddHostedService<LicenseActivationService>();

builder.Services.AddVezhaInfrastructure(builder.Configuration, cfg =>
{
    cfg.AddConsumer<TelemetryAcceptedConsumer>();
    cfg.AddConsumer<RemovableStorageConsumer>();
});

var app = builder.Build();

app.UseMetricServer();

app.Run();

namespace Vezha.AlertEvaluator
{
    public partial class Program { }
}
