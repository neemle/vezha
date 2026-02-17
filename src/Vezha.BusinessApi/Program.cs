using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Prometheus;
using Vezha.BusinessApi.Services;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Infrastructure;
using Vezha.Infrastructure.Data;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

builder.Services.AddSingleton<JwtService>();

var jwtSecret = builder.Configuration.GetValue("JWT_SECRET", "VezhaDevSecret_ChangeInProduction_AtLeast32Chars!")!;
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.MapInboundClaims = true;
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            ValidIssuer = builder.Configuration.GetValue("JWT_ISSUER", "vezha"),
            ValidAudience = builder.Configuration.GetValue("JWT_ISSUER", "vezha"),
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtSecret)),
            NameClaimType = System.IdentityModel.Tokens.Jwt.JwtRegisteredClaimNames.Sub
        };
        options.Events = new JwtBearerEvents
        {
            OnMessageReceived = context =>
            {
                var path = context.Request.Path.Value;
                if (path is not null
                    && context.Request.Path.StartsWithSegments("/api/servers")
                    && (path.EndsWith("/live-telemetry") || path.EndsWith("/terminal") || path.EndsWith("/vnc"))
                    && context.Request.Query.TryGetValue("token", out var token))
                {
                    context.Token = token;
                }
                return Task.CompletedTask;
            }
        };
    });

builder.Services.AddAuthorization();
builder.Services.AddVezhaInfrastructure(builder.Configuration);

var app = builder.Build();

app.UseSwagger();
app.UseSwaggerUI();

app.UseAuthentication();
app.UseAuthorization();

app.UseWebSockets();

app.UseMetricServer();
app.UseHttpMetrics();

app.MapControllers();

await app.Services.InitializeDatabasesAsync();

// Seed platform admin from environment variables
var adminEmail = app.Configuration.GetValue<string>("ADMIN_EMAIL");
var adminPassword = app.Configuration.GetValue<string>("ADMIN_PASSWORD");
if (!string.IsNullOrEmpty(adminEmail) && !string.IsNullOrEmpty(adminPassword))
{
    using var scope = app.Services.CreateScope();
    var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();
    if (!await db.Users.AnyAsync(u => u.Email == adminEmail))
    {
        db.Users.Add(new User
        {
            Id = Guid.NewGuid(),
            Email = adminEmail,
            PasswordHash = PasswordService.Hash(adminPassword),
            Name = "Platform Admin",
            IsPlatformAdmin = true,
            LicenseLevel = LicenseLevel.Unspecified,
            CreatedAt = DateTime.UtcNow
        });
        await db.SaveChangesAsync();
        app.Logger.LogInformation("Platform admin {Email} created", adminEmail);
    }
}

app.Run();

namespace Vezha.BusinessApi
{
    public partial class Program { }
}
