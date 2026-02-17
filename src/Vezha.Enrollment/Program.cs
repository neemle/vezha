using Prometheus;
using Vezha.Enrollment.GrpcServices;
using Vezha.Infrastructure;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddGrpc();
builder.Services.AddVezhaInfrastructure(builder.Configuration);

var app = builder.Build();

app.UseMetricServer();
app.MapGrpcService<EnrollmentGrpcService>();

app.Run();

namespace Vezha.Enrollment
{
    public partial class Program { }
}
