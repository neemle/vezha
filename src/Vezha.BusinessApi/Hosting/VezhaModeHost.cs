namespace Vezha.BusinessApi.Hosting;

public static class VezhaModeHost
{
    public static async Task<int> RunAsync(string[] args)
    {
        var mode = ServiceModeResolver.Resolve();
        if (mode == ServiceMode.DbMigrator)
            return await DbMigratorRunner.RunAsync(args);

        var builder = WebApplication.CreateBuilder(args);
        ModeStartup.ConfigureServices(builder, mode);

        var app = builder.Build();
        ModeStartup.ConfigurePipeline(app, mode);
        await app.RunAsync();
        return 0;
    }
}
