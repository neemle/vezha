using Microsoft.EntityFrameworkCore;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;

namespace Vezha.Infrastructure.Data;

public class BusinessDbContext : DbContext, IBusinessDbContext
{
    public BusinessDbContext(DbContextOptions<BusinessDbContext> options) : base(options) { }

    public DbSet<Customer> Customers => Set<Customer>();
    public DbSet<User> Users => Set<User>();
    public DbSet<Cluster> Clusters => Set<Cluster>();
    public DbSet<Server> Servers => Set<Server>();
    public DbSet<ClusterAccessGrant> ClusterAccessGrants => Set<ClusterAccessGrant>();
    public DbSet<EnrollmentOtp> EnrollmentOtps => Set<EnrollmentOtp>();
    public DbSet<ServerCertificate> ServerCertificates => Set<ServerCertificate>();
    public DbSet<AlertRule> AlertRules => Set<AlertRule>();
    public DbSet<AlertRuleGroup> AlertRuleGroups => Set<AlertRuleGroup>();
    public DbSet<ProcessFavorite> ProcessFavorites => Set<ProcessFavorite>();
    public DbSet<Incident> Incidents => Set<Incident>();
    public DbSet<IncidentEvent> IncidentEvents => Set<IncidentEvent>();
    public DbSet<NotificationChannel> NotificationChannels => Set<NotificationChannel>();
    public DbSet<TelegramLinkToken> TelegramLinkTokens => Set<TelegramLinkToken>();
    public DbSet<AuditLog> AuditLogs => Set<AuditLog>();
    public DbSet<GeoBlock> GeoBlocks => Set<GeoBlock>();
    public DbSet<ClusterInvitation> ClusterInvitations => Set<ClusterInvitation>();
    public DbSet<License> Licenses => Set<License>();
    public DbSet<ServerLicenseAssignment> ServerLicenseAssignments => Set<ServerLicenseAssignment>();
    public DbSet<DailyLicenseLog> DailyLicenseLogs => Set<DailyLicenseLog>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<Customer>(entity =>
        {
            entity.ToTable("customers");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.Name).HasColumnName("name").HasMaxLength(255).IsRequired();
            entity.Property(e => e.LicenseLevel).HasColumnName("license_level")
                .HasConversion<string>();
            entity.Property(e => e.LicenseExpiresAt).HasColumnName("license_expires_at");
            entity.Property(e => e.PlatformPaused).HasColumnName("platform_paused");
            entity.Property(e => e.CreatedAt).HasColumnName("created_at");
        });

        modelBuilder.Entity<User>(entity =>
        {
            entity.ToTable("users");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.Email).HasColumnName("email").HasMaxLength(255).IsRequired();
            entity.Property(e => e.PasswordHash).HasColumnName("password_hash").IsRequired();
            entity.Property(e => e.Name).HasColumnName("name").HasMaxLength(255).IsRequired();
            entity.Property(e => e.IsPlatformAdmin).HasColumnName("is_platform_admin");
            entity.Property(e => e.CustomerId).HasColumnName("customer_id");
            entity.Property(e => e.CreatedAt).HasColumnName("created_at");
            entity.Property(e => e.UpdatedAt).HasColumnName("updated_at");
            entity.HasIndex(e => e.Email).IsUnique();
            entity.HasOne(e => e.Customer).WithMany(c => c.Users).HasForeignKey(e => e.CustomerId);
        });

        modelBuilder.Entity<Cluster>(entity =>
        {
            entity.ToTable("clusters");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.OwnerId).HasColumnName("owner_id");
            entity.Property(e => e.Name).HasColumnName("name").HasMaxLength(255).IsRequired();
            entity.Property(e => e.OfflineThresholdSeconds).HasColumnName("offline_threshold_seconds").HasDefaultValue(60);
            entity.Property(e => e.IpMismatchPolicy).HasColumnName("ip_mismatch_policy")
                .HasConversion<string>().HasDefaultValue(Vezha.Domain.Enums.IpMismatchPolicy.Allow);
            entity.Property(e => e.GlobalIncidentNotifyAll).HasColumnName("global_incident_notify_all");
            entity.Property(e => e.MetricWindowConfigJson).HasColumnName("metric_window_config").HasColumnType("jsonb");
            entity.Property(e => e.SelectedChartsJson).HasColumnName("selected_charts").HasColumnType("jsonb");
            entity.Property(e => e.CreatedAt).HasColumnName("created_at");
            entity.HasOne(e => e.Owner).WithMany(u => u.OwnedClusters).HasForeignKey(e => e.OwnerId);
        });

        modelBuilder.Entity<Server>(entity =>
        {
            entity.ToTable("servers");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.ClusterId).HasColumnName("cluster_id");
            entity.Property(e => e.Name).HasColumnName("name").HasMaxLength(255).IsRequired();
            entity.Property(e => e.Hostname).HasColumnName("hostname").HasMaxLength(255);
            entity.Property(e => e.Os).HasColumnName("os").HasMaxLength(64);
            entity.Property(e => e.Alias).HasColumnName("alias").HasMaxLength(255);
            entity.Property(e => e.PinnedIp).HasColumnName("pinned_ip").HasMaxLength(45);
            entity.Property(e => e.ObservedIp).HasColumnName("observed_ip").HasMaxLength(45);
            entity.Property(e => e.AgentPublicIp).HasColumnName("agent_public_ip").HasMaxLength(45);
            entity.Property(e => e.PlatformPaused).HasColumnName("platform_paused");
            entity.Property(e => e.IngestMode).HasColumnName("ingest_mode")
                .HasConversion<string>();
            entity.Property(e => e.LastSeenAt).HasColumnName("last_seen_at");
            entity.Property(e => e.CreatedAt).HasColumnName("created_at");
            entity.HasOne(e => e.Cluster).WithMany(c => c.Servers).HasForeignKey(e => e.ClusterId);
        });

        modelBuilder.Entity<ClusterAccessGrant>(entity =>
        {
            entity.ToTable("cluster_access_grants");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.ClusterId).HasColumnName("cluster_id");
            entity.Property(e => e.UserId).HasColumnName("user_id");
            entity.Property(e => e.Role).HasColumnName("role").HasConversion<string>();
            entity.Property(e => e.CreatedAt).HasColumnName("created_at");
            entity.HasOne(e => e.Cluster).WithMany(c => c.AccessGrants).HasForeignKey(e => e.ClusterId);
            entity.HasOne(e => e.User).WithMany(u => u.ClusterAccessGrants).HasForeignKey(e => e.UserId);
            entity.HasIndex(e => new { e.ClusterId, e.UserId }).IsUnique();
        });

        modelBuilder.Entity<EnrollmentOtp>(entity =>
        {
            entity.ToTable("enrollment_otps");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.ClusterId).HasColumnName("cluster_id");
            entity.Property(e => e.ServerId).HasColumnName("server_id");
            entity.Property(e => e.OtpHash).HasColumnName("otp_hash").IsRequired();
            entity.Property(e => e.Type).HasColumnName("type").HasConversion<string>();
            entity.Property(e => e.ExpiresAt).HasColumnName("expires_at");
            entity.Property(e => e.UsedAt).HasColumnName("used_at");
            entity.HasOne(e => e.Cluster).WithMany().HasForeignKey(e => e.ClusterId);
            entity.HasOne(e => e.Server).WithMany().HasForeignKey(e => e.ServerId);
        });

        modelBuilder.Entity<ServerCertificate>(entity =>
        {
            entity.ToTable("server_certificates");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.ServerId).HasColumnName("server_id");
            entity.Property(e => e.Serial).HasColumnName("serial").HasMaxLength(64).IsRequired();
            entity.Property(e => e.NotBefore).HasColumnName("not_before");
            entity.Property(e => e.NotAfter).HasColumnName("not_after");
            entity.Property(e => e.RevokedAt).HasColumnName("revoked_at");
            entity.HasOne(e => e.Server).WithMany(s => s.Certificates).HasForeignKey(e => e.ServerId);
        });

        modelBuilder.Entity<AlertRule>(entity =>
        {
            entity.ToTable("alert_rules");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.UserId).HasColumnName("user_id");
            entity.Property(e => e.ClusterId).HasColumnName("cluster_id");
            entity.Property(e => e.MetricKey).HasColumnName("metric_key").HasMaxLength(128).IsRequired();
            entity.Property(e => e.DimensionFilterJson).HasColumnName("dimension_filter").HasColumnType("jsonb");
            entity.Property(e => e.Comparator).HasColumnName("comparator").HasConversion<string>();
            entity.Property(e => e.WarnEnabled).HasColumnName("warn_enabled");
            entity.Property(e => e.WarnThreshold).HasColumnName("warn_threshold");
            entity.Property(e => e.CritEnabled).HasColumnName("crit_enabled");
            entity.Property(e => e.CritThreshold).HasColumnName("crit_threshold");
            entity.Property(e => e.CooldownSeconds).HasColumnName("cooldown_seconds").HasDefaultValue(300);
            entity.Property(e => e.ChannelsJson).HasColumnName("channels").HasColumnType("jsonb");
            entity.Property(e => e.CreatedAt).HasColumnName("created_at");
            entity.Property(e => e.TargetUserId).HasColumnName("target_user_id");
            entity.Property(e => e.GroupId).HasColumnName("group_id");
            entity.HasOne(e => e.User).WithMany(u => u.AlertRules).HasForeignKey(e => e.UserId);
            entity.HasOne(e => e.Cluster).WithMany(c => c.AlertRules).HasForeignKey(e => e.ClusterId);
            entity.HasOne(e => e.TargetUser).WithMany().HasForeignKey(e => e.TargetUserId).OnDelete(DeleteBehavior.SetNull);
            entity.HasOne(e => e.Group).WithMany(g => g.Rules).HasForeignKey(e => e.GroupId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<AlertRuleGroup>(entity =>
        {
            entity.ToTable("alert_rule_groups");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.UserId).HasColumnName("user_id");
            entity.Property(e => e.ClusterId).HasColumnName("cluster_id");
            entity.Property(e => e.Name).HasColumnName("name").HasMaxLength(255).IsRequired();
            entity.Property(e => e.CooldownSeconds).HasColumnName("cooldown_seconds").HasDefaultValue(300);
            entity.Property(e => e.ChannelsJson).HasColumnName("channels").HasColumnType("jsonb");
            entity.Property(e => e.CreatedAt).HasColumnName("created_at");
            entity.HasOne(e => e.User).WithMany(u => u.AlertRuleGroups).HasForeignKey(e => e.UserId);
            entity.HasOne(e => e.Cluster).WithMany(c => c.AlertRuleGroups).HasForeignKey(e => e.ClusterId);
        });

        modelBuilder.Entity<ProcessFavorite>(entity =>
        {
            entity.ToTable("process_favorites");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.UserId).HasColumnName("user_id");
            entity.Property(e => e.ClusterId).HasColumnName("cluster_id");
            entity.Property(e => e.CmdlinePattern).HasColumnName("cmdline_pattern").HasMaxLength(512).IsRequired();
            entity.Property(e => e.DisplayName).HasColumnName("display_name").HasMaxLength(255).IsRequired();
            entity.Property(e => e.CreatedAt).HasColumnName("created_at");
            entity.HasOne(e => e.User).WithMany(u => u.ProcessFavorites).HasForeignKey(e => e.UserId);
            entity.HasOne(e => e.Cluster).WithMany(c => c.ProcessFavorites).HasForeignKey(e => e.ClusterId);
            entity.HasIndex(e => new { e.ClusterId, e.CmdlinePattern }).IsUnique();
        });

        modelBuilder.Entity<Incident>(entity =>
        {
            entity.ToTable("incidents");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.ClusterId).HasColumnName("cluster_id");
            entity.Property(e => e.ServerId).HasColumnName("server_id");
            entity.Property(e => e.Type).HasColumnName("type").HasConversion<string>();
            entity.Property(e => e.Severity).HasColumnName("severity").HasConversion<string>();
            entity.Property(e => e.IsGlobal).HasColumnName("is_global");
            entity.Property(e => e.StartedAt).HasColumnName("started_at");
            entity.Property(e => e.EndedAt).HasColumnName("ended_at");
            entity.Property(e => e.MetadataJson).HasColumnName("metadata").HasColumnType("jsonb");
            entity.HasOne(e => e.Cluster).WithMany(c => c.Incidents).HasForeignKey(e => e.ClusterId);
            entity.HasOne(e => e.Server).WithMany(s => s.Incidents).HasForeignKey(e => e.ServerId);
        });

        modelBuilder.Entity<IncidentEvent>(entity =>
        {
            entity.ToTable("incident_events");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.IncidentId).HasColumnName("incident_id");
            entity.Property(e => e.EventType).HasColumnName("event_type").HasMaxLength(64).IsRequired();
            entity.Property(e => e.Message).HasColumnName("message").IsRequired();
            entity.Property(e => e.CreatedAt).HasColumnName("created_at");
            entity.HasOne(e => e.Incident).WithMany(i => i.Events).HasForeignKey(e => e.IncidentId);
        });

        modelBuilder.Entity<NotificationChannel>(entity =>
        {
            entity.ToTable("notification_channels");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.UserId).HasColumnName("user_id");
            entity.Property(e => e.Type).HasColumnName("type").HasConversion<string>();
            entity.Property(e => e.ConfigJson).HasColumnName("config").HasColumnType("jsonb");
            entity.Property(e => e.DisplayName).HasColumnName("display_name").HasMaxLength(100);
            entity.Property(e => e.Verified).HasColumnName("verified");
            entity.HasOne(e => e.User).WithMany(u => u.NotificationChannels).HasForeignKey(e => e.UserId);
        });

        modelBuilder.Entity<TelegramLinkToken>(entity =>
        {
            entity.ToTable("telegram_link_tokens");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.UserId).HasColumnName("user_id");
            entity.Property(e => e.Token).HasColumnName("token").HasMaxLength(64).IsRequired();
            entity.Property(e => e.ExpiresAt).HasColumnName("expires_at");
            entity.Property(e => e.UsedAt).HasColumnName("used_at");
            entity.HasOne(e => e.User).WithMany().HasForeignKey(e => e.UserId);
        });

        modelBuilder.Entity<AuditLog>(entity =>
        {
            entity.ToTable("audit_log");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.ClusterId).HasColumnName("cluster_id");
            entity.Property(e => e.ActorType).HasColumnName("actor_type").HasConversion<string>();
            entity.Property(e => e.ActorId).HasColumnName("actor_id").HasMaxLength(128).IsRequired();
            entity.Property(e => e.Action).HasColumnName("action").HasConversion<string>();
            entity.Property(e => e.ResourceType).HasColumnName("resource_type").HasMaxLength(64).IsRequired();
            entity.Property(e => e.ResourceId).HasColumnName("resource_id").HasMaxLength(128).IsRequired();
            entity.Property(e => e.MetadataJson).HasColumnName("metadata").HasColumnType("jsonb");
            entity.Property(e => e.Ip).HasColumnName("ip").HasMaxLength(45);
            entity.Property(e => e.CreatedAt).HasColumnName("created_at");
            entity.HasIndex(e => e.ClusterId);
            entity.HasIndex(e => e.CreatedAt);
        });

        modelBuilder.Entity<ClusterInvitation>(entity =>
        {
            entity.ToTable("cluster_invitations");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.ClusterId).HasColumnName("cluster_id");
            entity.Property(e => e.Email).HasColumnName("email").HasMaxLength(255).IsRequired();
            entity.Property(e => e.Role).HasColumnName("role").HasConversion<string>();
            entity.Property(e => e.InvitedByUserId).HasColumnName("invited_by_user_id");
            entity.Property(e => e.CreatedAt).HasColumnName("created_at");
            entity.HasOne(e => e.Cluster).WithMany(c => c.Invitations).HasForeignKey(e => e.ClusterId);
            entity.HasOne(e => e.InvitedByUser).WithMany().HasForeignKey(e => e.InvitedByUserId);
            entity.HasIndex(e => new { e.ClusterId, e.Email }).IsUnique();
        });

        modelBuilder.Entity<GeoBlock>(entity =>
        {
            entity.ToTable("geo_blocks");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.CustomerId).HasColumnName("customer_id");
            entity.Property(e => e.Level).HasColumnName("level").HasConversion<string>();
            entity.Property(e => e.Code).HasColumnName("code").HasMaxLength(64).IsRequired();
            entity.Property(e => e.CreatedAt).HasColumnName("created_at");
            entity.HasOne(e => e.Customer).WithMany(c => c.GeoBlocks).HasForeignKey(e => e.CustomerId);
        });

        modelBuilder.Entity<License>(entity =>
        {
            entity.ToTable("licenses");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.CustomerId).HasColumnName("customer_id");
            entity.Property(e => e.Level).HasColumnName("level").HasConversion<string>();
            entity.Property(e => e.StartDate).HasColumnName("start_date");
            entity.Property(e => e.DurationMonths).HasColumnName("duration_months");
            entity.Property(e => e.EndDate).HasColumnName("end_date");
            entity.Property(e => e.PausedAt).HasColumnName("paused_at");
            entity.Property(e => e.PauseReason).HasColumnName("pause_reason").HasMaxLength(500);
            entity.Property(e => e.CancelledAt).HasColumnName("cancelled_at");
            entity.Property(e => e.CancelReason).HasColumnName("cancel_reason")
                .HasConversion<string>();
            entity.Property(e => e.CancelComment).HasColumnName("cancel_comment").HasMaxLength(500);
            entity.Property(e => e.DeletedAt).HasColumnName("deleted_at");
            entity.Property(e => e.CreatedByUserId).HasColumnName("created_by_user_id");
            entity.Property(e => e.CreatedAt).HasColumnName("created_at");
            entity.HasOne(e => e.Customer).WithMany().HasForeignKey(e => e.CustomerId);
            entity.HasOne(e => e.CreatedBy).WithMany().HasForeignKey(e => e.CreatedByUserId);
            entity.HasIndex(e => e.CustomerId);
        });

        modelBuilder.Entity<ServerLicenseAssignment>(entity =>
        {
            entity.ToTable("server_license_assignments");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.ServerId).HasColumnName("server_id");
            entity.Property(e => e.LicenseId).HasColumnName("license_id");
            entity.Property(e => e.ActivatesAt).HasColumnName("activates_at");
            entity.Property(e => e.DeactivatedAt).HasColumnName("deactivated_at");
            entity.Property(e => e.IsPending).HasColumnName("is_pending");
            entity.HasOne(e => e.Server).WithMany().HasForeignKey(e => e.ServerId);
            entity.HasOne(e => e.License).WithMany(l => l.Assignments).HasForeignKey(e => e.LicenseId);
            entity.HasIndex(e => e.ServerId);
        });

        modelBuilder.Entity<DailyLicenseLog>(entity =>
        {
            entity.ToTable("daily_license_logs");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.ServerId).HasColumnName("server_id");
            entity.Property(e => e.LicenseId).HasColumnName("license_id");
            entity.Property(e => e.Date).HasColumnName("date");
            entity.Property(e => e.Level).HasColumnName("level").HasConversion<string>();
            entity.HasOne(e => e.Server).WithMany().HasForeignKey(e => e.ServerId);
            entity.HasOne(e => e.License).WithMany().HasForeignKey(e => e.LicenseId);
            entity.HasIndex(e => new { e.ServerId, e.Date }).IsUnique();
        });
    }
}
