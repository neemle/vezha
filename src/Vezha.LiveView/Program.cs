using Prometheus;
using Vezha.LiveView.GrpcServices;
using Vezha.Infrastructure;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddGrpc();
builder.Services.AddVezhaInfrastructure(builder.Configuration);

var app = builder.Build();

app.UseMetricServer();
app.MapGrpcService<LiveViewGrpcService>();

app.Run();

namespace Vezha.LiveView
{
    public partial class Program { }
}
