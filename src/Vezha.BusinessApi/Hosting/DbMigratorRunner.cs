using System.Security.Cryptography;
using Microsoft.AspNetCore.Cryptography.KeyDerivation;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Infrastructure.Data;

namespace Vezha.BusinessApi.Hosting;

public static class DbMigratorRunner
{
    public static async Task<int> RunAsync(string[] args)
    {
        using var sp = BuildServiceProvider();

        if (args.Length == 0)
            return PrintUsage();

        try
        {
            return args[0] switch
            {
                "migrate" => await HandleMigrate(sp, args),
                "seed" => await HandleSeed(sp),
                "init-metrics" => await HandleInitMetrics(sp),
                _ => PrintUsage()
            };
        }
        catch (Exception ex)
        {
            WriteError(ex.Message);
            return 1;
        }
    }

    private static ServiceProvider BuildServiceProvider()
    {
        var config = new ConfigurationBuilder().AddEnvironmentVariables().Build();
        var services = new ServiceCollection();
        services.AddSingleton<IConfiguration>(config);
        services.AddDbContext<BusinessDbContext>(options =>
            options.UseNpgsql(config.GetConnectionString("BusinessDb"))
                .ConfigureWarnings(w => w.Ignore(
                    Microsoft.EntityFrameworkCore.Diagnostics.RelationalEventId.PendingModelChangesWarning)));
        services.AddSingleton<MetricsDbInitializer>();
        return services.BuildServiceProvider();
    }

    private static int PrintUsage()
    {
        Console.WriteLine("Usage: db-migrator <command>");
        Console.WriteLine();
        Console.WriteLine("Commands:");
        Console.WriteLine("  migrate up [--target <name>]  Apply pending migrations");
        Console.WriteLine("  migrate down <target>         Revert to target (\"0\" = revert all)");
        Console.WriteLine("  migrate list                  Show migration status");
        Console.WriteLine("  seed                          Create platform admin from env vars");
        Console.WriteLine("  init-metrics                  Initialize TimescaleDB hypertables");
        return 1;
    }

    private static async Task<int> HandleMigrate(ServiceProvider sp, string[] args)
    {
        if (args.Length < 2)
        {
            Console.WriteLine("Usage: db-migrator migrate <up|down|list>");
            return 1;
        }

        return args[1] switch
        {
            "up" => await MigrateUp(sp, ParseTarget(args)),
            "down" => await MigrateDown(sp, args),
            "list" => await MigrateList(sp),
            _ => PrintUsage()
        };
    }

    private static string? ParseTarget(string[] args)
    {
        for (var i = 2; i < args.Length - 1; i++)
        {
            if (args[i] == "--target")
                return args[i + 1];
        }

        return null;
    }

    private static async Task<int> MigrateUp(ServiceProvider sp, string? target)
    {
        using var scope = sp.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();
        var migrator = db.GetInfrastructure().GetRequiredService<IMigrator>();

        Console.WriteLine(target is not null
            ? $"Applying migrations up to '{target}'..."
            : "Applying all pending migrations...");

        await migrator.MigrateAsync(target);
        WriteSuccess("Migrations applied successfully.");
        return 0;
    }

    private static async Task<int> MigrateDown(ServiceProvider sp, string[] args)
    {
        if (args.Length < 3)
        {
            Console.WriteLine("Usage: db-migrator migrate down <target>");
            Console.WriteLine("  Use \"0\" to revert all migrations.");
            return 1;
        }

        using var scope = sp.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();
        var migrator = db.GetInfrastructure().GetRequiredService<IMigrator>();
        var target = args[2] == "0" ? "0" : args[2];

        Console.WriteLine($"Reverting migrations to '{target}'...");
        await migrator.MigrateAsync(target);
        WriteSuccess("Migrations reverted successfully.");
        return 0;
    }

    private static async Task<int> MigrateList(ServiceProvider sp)
    {
        using var scope = sp.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();
        var applied = (await db.Database.GetAppliedMigrationsAsync()).ToHashSet();
        var all = db.Database.GetMigrations();

        Console.WriteLine("Migrations:");
        foreach (var migration in all)
        {
            var isApplied = applied.Contains(migration);
            Console.ForegroundColor = isApplied ? ConsoleColor.Green : ConsoleColor.Yellow;
            Console.WriteLine(isApplied ? $"  [applied]  {migration}" : $"  [pending]  {migration}");
        }

        Console.ResetColor();
        return 0;
    }

    private static async Task<int> HandleSeed(ServiceProvider sp)
    {
        var config = sp.GetRequiredService<IConfiguration>();
        var email = config.GetValue<string>("ADMIN_EMAIL");
        var password = config.GetValue<string>("ADMIN_PASSWORD");

        if (string.IsNullOrEmpty(email) || string.IsNullOrEmpty(password))
        {
            WriteError("ADMIN_EMAIL and ADMIN_PASSWORD env vars are required.");
            return 1;
        }

        using var scope = sp.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<BusinessDbContext>();
        if (await db.Users.AnyAsync(u => u.Email == email))
        {
            WriteSuccess($"Admin user '{email}' already exists.");
            return 0;
        }

        return await CreateAdminUser(db, email, password);
    }

    private static async Task<int> CreateAdminUser(BusinessDbContext db, string email, string password)
    {
        var customer = new Customer
        {
            Id = Guid.NewGuid(),
            Name = "Platform Administration",
            LicenseLevel = LicenseLevel.Unspecified,
            CreatedAt = DateTime.UtcNow
        };
        db.Customers.Add(customer);
        db.Users.Add(new User
        {
            Id = Guid.NewGuid(),
            Email = email,
            PasswordHash = HashPassword(password),
            Name = "Platform Admin",
            IsPlatformAdmin = true,
            CustomerId = customer.Id,
            CreatedAt = DateTime.UtcNow
        });

        await db.SaveChangesAsync();
        WriteSuccess($"Platform admin '{email}' created.");
        return 0;
    }

    private static string HashPassword(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = KeyDerivation.Pbkdf2(password, salt, KeyDerivationPrf.HMACSHA256, 100000, 32);
        var combined = new byte[49];
        combined[0] = 0x01;
        Buffer.BlockCopy(salt, 0, combined, 1, 16);
        Buffer.BlockCopy(hash, 0, combined, 17, 32);
        return Convert.ToBase64String(combined);
    }

    private static async Task<int> HandleInitMetrics(ServiceProvider sp)
    {
        var initializer = sp.GetRequiredService<MetricsDbInitializer>();
        Console.WriteLine("Initializing TimescaleDB hypertables and compression policies...");
        await initializer.InitializeAsync();
        WriteSuccess("TimescaleDB initialized successfully.");
        return 0;
    }

    private static void WriteSuccess(string message)
    {
        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine(message);
        Console.ResetColor();
    }

    private static void WriteError(string message)
    {
        Console.ForegroundColor = ConsoleColor.Red;
        Console.Error.WriteLine($"Error: {message}");
        Console.ResetColor();
    }
}
