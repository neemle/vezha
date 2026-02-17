using Microsoft.EntityFrameworkCore;
using Vezha.Domain.Entities;

namespace Vezha.Domain.Interfaces;

public interface IBusinessDbContext
{
    DbSet<User> Users { get; }
    DbSet<Cluster> Clusters { get; }
    DbSet<Server> Servers { get; }
    DbSet<ClusterAccessGrant> ClusterAccessGrants { get; }
    DbSet<EnrollmentOtp> EnrollmentOtps { get; }
    DbSet<ServerCertificate> ServerCertificates { get; }
    DbSet<AlertRule> AlertRules { get; }
    DbSet<Incident> Incidents { get; }
    DbSet<IncidentEvent> IncidentEvents { get; }
    DbSet<NotificationChannel> NotificationChannels { get; }
    DbSet<TelegramLinkToken> TelegramLinkTokens { get; }
    DbSet<AuditLog> AuditLogs { get; }
    DbSet<GeoBlock> GeoBlocks { get; }
    DbSet<ClusterInvitation> ClusterInvitations { get; }

    Task<int> SaveChangesAsync(CancellationToken cancellationToken = default);
}
