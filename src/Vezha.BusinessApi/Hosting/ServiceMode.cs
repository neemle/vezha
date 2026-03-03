namespace Vezha.BusinessApi.Hosting;

public enum ServiceMode
{
    BusinessApi,
    Enrollment,
    Ingress,
    LiveView,
    AlertEvaluator,
    Notifications,
    AuditExport,
    DbMigrator
}

public static class ServiceModeResolver
{
    private static readonly IReadOnlyDictionary<string, ServiceMode> ModeMap =
        new Dictionary<string, ServiceMode>(StringComparer.OrdinalIgnoreCase)
        {
            ["business-api"] = ServiceMode.BusinessApi,
            ["businessapi"] = ServiceMode.BusinessApi,
            ["vezha.businessapi"] = ServiceMode.BusinessApi,
            ["enrollment"] = ServiceMode.Enrollment,
            ["vezha.enrollment"] = ServiceMode.Enrollment,
            ["ingress"] = ServiceMode.Ingress,
            ["vezha.ingress"] = ServiceMode.Ingress,
            ["live-view"] = ServiceMode.LiveView,
            ["liveview"] = ServiceMode.LiveView,
            ["vezha.liveview"] = ServiceMode.LiveView,
            ["alert-evaluator"] = ServiceMode.AlertEvaluator,
            ["alertevaluator"] = ServiceMode.AlertEvaluator,
            ["vezha.alertevaluator"] = ServiceMode.AlertEvaluator,
            ["notifications"] = ServiceMode.Notifications,
            ["vezha.notifications"] = ServiceMode.Notifications,
            ["audit-export"] = ServiceMode.AuditExport,
            ["auditexport"] = ServiceMode.AuditExport,
            ["vezha.auditexport"] = ServiceMode.AuditExport,
            ["db-migrator"] = ServiceMode.DbMigrator,
            ["dbmigrator"] = ServiceMode.DbMigrator,
            ["vezha.dbmigrator"] = ServiceMode.DbMigrator
        };

    private static readonly string[] PublicModes =
    [
        "business-api",
        "enrollment",
        "ingress",
        "live-view",
        "alert-evaluator",
        "notifications",
        "audit-export",
        "db-migrator"
    ];

    public static ServiceMode Resolve()
    {
        var mode = Environment.GetEnvironmentVariable("MODE");
        if (string.IsNullOrWhiteSpace(mode))
            return ResolveLegacyServiceName();

        var normalized = mode.Trim();
        if (ModeMap.TryGetValue(normalized, out var resolved))
            return resolved;

        throw new InvalidOperationException(
            $"Unsupported MODE value '{mode}'. Allowed values: {string.Join(", ", PublicModes)}.");
    }

    private static ServiceMode ResolveLegacyServiceName()
    {
        var legacyName = Environment.GetEnvironmentVariable("SERVICE_NAME");
        if (string.IsNullOrWhiteSpace(legacyName))
            return ServiceMode.BusinessApi;

        var normalized = legacyName.Trim();
        if (ModeMap.TryGetValue(normalized, out var mode))
            return mode;

        return ServiceMode.BusinessApi;
    }
}
