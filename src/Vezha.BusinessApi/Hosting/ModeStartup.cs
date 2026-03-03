using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http;
using Microsoft.IdentityModel.Tokens;
using Prometheus;
using Vezha.AlertEvaluator.Consumers;
using Vezha.AlertEvaluator.Services;
using Vezha.AuditExport.Consumers;
using Vezha.AuditExport.Services;
using Vezha.BusinessApi.Services;
using Vezha.Domain.Interfaces;
using Vezha.Enrollment.GrpcServices;
using Vezha.Infrastructure;
using Vezha.Ingress.GrpcServices;
using Vezha.Ingress.Services;
using Vezha.LiveView.GrpcServices;
using Vezha.Notifications.Consumers;
using Vezha.Notifications.Services;

namespace Vezha.BusinessApi.Hosting;

public static class ModeStartup
{
    public static void ConfigureServices(WebApplicationBuilder builder, ServiceMode mode)
    {
        switch (mode)
        {
            case ServiceMode.BusinessApi:
                ConfigureBusinessApiServices(builder);
                break;
            case ServiceMode.Enrollment:
                ConfigureEnrollmentServices(builder);
                break;
            case ServiceMode.Ingress:
                ConfigureIngressServices(builder);
                break;
            case ServiceMode.LiveView:
                ConfigureLiveViewServices(builder);
                break;
            case ServiceMode.AlertEvaluator:
                ConfigureAlertEvaluatorServices(builder);
                break;
            case ServiceMode.Notifications:
                ConfigureNotificationsServices(builder);
                break;
            case ServiceMode.AuditExport:
                ConfigureAuditExportServices(builder);
                break;
            default:
                throw new InvalidOperationException($"Unsupported startup mode: {mode}.");
        }
    }

    public static void ConfigurePipeline(WebApplication app, ServiceMode mode)
    {
        app.UseMetricServer();

        switch (mode)
        {
            case ServiceMode.BusinessApi:
                ConfigureBusinessApiPipeline(app);
                break;
            case ServiceMode.Enrollment:
                app.MapGrpcService<EnrollmentGrpcService>();
                break;
            case ServiceMode.Ingress:
                app.MapGrpcService<AgentControlService>();
                break;
            case ServiceMode.LiveView:
                app.MapGrpcService<LiveViewGrpcService>();
                break;
            case ServiceMode.AlertEvaluator:
            case ServiceMode.Notifications:
            case ServiceMode.AuditExport:
                break;
            default:
                throw new InvalidOperationException($"Unsupported startup mode: {mode}.");
        }
    }

    private static void ConfigureBusinessApiServices(WebApplicationBuilder builder)
    {
        builder.Services.AddControllers();
        builder.Services.AddEndpointsApiExplorer();
        builder.Services.AddSwaggerGen();
        builder.Services.AddSingleton<JwtService>();
        ConfigureJwtAuthentication(builder.Services, builder.Configuration);
        builder.Services.AddAuthorization();
        builder.Services.AddVezhaInfrastructure(builder.Configuration);
    }

    private static void ConfigureEnrollmentServices(WebApplicationBuilder builder)
    {
        builder.Services.AddGrpc();
        builder.Services.AddVezhaInfrastructure(builder.Configuration);
    }

    private static void ConfigureIngressServices(WebApplicationBuilder builder)
    {
        builder.Services.AddGrpc();
        builder.Services.AddSingleton<LiveViewBuffer>();
        builder.Services.AddVezhaInfrastructure(builder.Configuration);
    }

    private static void ConfigureLiveViewServices(WebApplicationBuilder builder)
    {
        builder.Services.AddGrpc();
        builder.Services.AddVezhaInfrastructure(builder.Configuration);
    }

    private static void ConfigureAlertEvaluatorServices(WebApplicationBuilder builder)
    {
        builder.Services.AddSingleton<AlertEvaluationService>();
        builder.Services.AddHostedService<OfflineDetectionService>();
        builder.Services.AddHostedService<LicenseActivationService>();
        builder.Services.AddVezhaInfrastructure(builder.Configuration, cfg =>
        {
            cfg.AddConsumer<TelemetryAcceptedConsumer>();
            cfg.AddConsumer<RemovableStorageConsumer>();
        });
    }

    private static void ConfigureNotificationsServices(WebApplicationBuilder builder)
    {
        builder.Services.AddHttpClient();
        builder.Services.AddSingleton<IEmailSender, EmailSenderService>();
        builder.Services.AddSingleton<ITelegramSender, TelegramSenderService>();
        builder.Services.AddSingleton<TelegramLinkHandler>();
        builder.Services.AddHostedService<TelegramPollingService>();
        builder.Services.AddVezhaInfrastructure(builder.Configuration, cfg =>
        {
            cfg.AddConsumer<NotificationRequestConsumer>();
        });
    }

    private static void ConfigureAuditExportServices(WebApplicationBuilder builder)
    {
        builder.Services.AddHostedService<AuditExportJob>();
        builder.Services.AddVezhaInfrastructure(builder.Configuration, cfg =>
        {
            cfg.AddConsumer<AuditAppendConsumer>();
        });
    }

    private static void ConfigureBusinessApiPipeline(WebApplication app)
    {
        var hasSpaIndex = HasSpaIndex(app);
        if (hasSpaIndex)
        {
            app.UseDefaultFiles();
            app.UseStaticFiles();
        }

        app.UseSwagger();
        app.UseSwaggerUI();
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseWebSockets();
        app.UseHttpMetrics();
        app.MapControllers();

        if (hasSpaIndex)
            MapSpaFallback(app);
    }

    private static bool HasSpaIndex(WebApplication app)
    {
        var webRoot = app.Environment.WebRootPath;
        return !string.IsNullOrWhiteSpace(webRoot) && File.Exists(Path.Combine(webRoot, "index.html"));
    }

    private static void MapSpaFallback(WebApplication app)
    {
        var indexPath = Path.Combine(app.Environment.WebRootPath!, "index.html");
        app.MapFallback(async context =>
        {
            if (IsApiOrInternalRoute(context.Request.Path))
            {
                context.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }

            context.Response.ContentType = "text/html; charset=utf-8";
            await context.Response.SendFileAsync(indexPath);
        });
    }

    private static bool IsApiOrInternalRoute(PathString path)
    {
        return path.StartsWithSegments("/api")
            || path.StartsWithSegments("/swagger")
            || path.StartsWithSegments("/metrics");
    }

    private static void ConfigureJwtAuthentication(IServiceCollection services, IConfiguration configuration)
    {
        var jwtSecret = configuration.GetValue("JWT_SECRET", "VezhaDevSecret_ChangeInProduction_AtLeast32Chars!")!;
        services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
            .AddJwtBearer(options =>
            {
                options.MapInboundClaims = true;
                options.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidateAudience = true,
                    ValidateLifetime = true,
                    ValidateIssuerSigningKey = true,
                    ValidIssuer = configuration.GetValue("JWT_ISSUER", "vezha"),
                    ValidAudience = configuration.GetValue("JWT_ISSUER", "vezha"),
                    IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtSecret)),
                    NameClaimType = System.IdentityModel.Tokens.Jwt.JwtRegisteredClaimNames.Sub
                };
                options.Events = new JwtBearerEvents
                {
                    OnMessageReceived = context =>
                    {
                        var path = context.Request.Path.Value;
                        if (path is null || !context.Request.Query.TryGetValue("token", out var token))
                            return Task.CompletedTask;

                        var isServerWs = context.Request.Path.StartsWithSegments("/api/servers")
                            && (path.EndsWith("/live-telemetry")
                                || path.EndsWith("/terminal")
                                || path.EndsWith("/vnc"));
                        var isAdminDashboard = context.Request.Path.StartsWithSegments("/api/platform-admin")
                            && path.EndsWith("/dashboard");

                        if (isServerWs || isAdminDashboard)
                            context.Token = token;

                        return Task.CompletedTask;
                    }
                };
            });
    }
}
