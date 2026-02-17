using MassTransit;
using Prometheus;
using Vezha.AuditExport.Consumers;
using Vezha.AuditExport.Services;
using Vezha.Infrastructure;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddHostedService<AuditExportJob>();

builder.Services.AddVezhaInfrastructure(builder.Configuration, cfg =>
{
    cfg.AddConsumer<AuditAppendConsumer>();
});

var app = builder.Build();

app.UseMetricServer();

app.Run();

namespace Vezha.AuditExport
{
    public partial class Program { }
}
