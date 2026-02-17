using Prometheus;
using Vezha.Ingress.GrpcServices;
using Vezha.Ingress.Services;
using Vezha.Infrastructure;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddGrpc();
builder.Services.AddSingleton<LiveViewBuffer>();
builder.Services.AddVezhaInfrastructure(builder.Configuration);

var app = builder.Build();

app.UseMetricServer();
app.MapGrpcService<AgentControlService>();

app.Run();

namespace Vezha.Ingress
{
    public partial class Program { }
}
