using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Xunit;

namespace Vezha.UnitTests.Domain;

public class EntityTests
{
    [Fact]
    public void Customer_LicenseFields_DefaultValues_AreCorrect()
    {
        var customer = new Customer();

        Assert.Equal(LicenseLevel.Unspecified, customer.LicenseLevel);
        Assert.Null(customer.LicenseExpiresAt);
        Assert.False(customer.PlatformPaused);
        Assert.Empty(customer.GeoBlocks);
    }

    [Fact]
    public void Customer_IsInGracePeriod_True_WhenCreatedRecently()
    {
        var customer = new Customer
        {
            CreatedAt = DateTime.UtcNow.AddDays(-10),
            LicenseLevel = LicenseLevel.Level360
        };

        Assert.True(customer.IsInGracePeriod);
    }

    [Fact]
    public void Customer_IsInGracePeriod_False_WhenCreatedOver30DaysAgo()
    {
        var customer = new Customer
        {
            CreatedAt = DateTime.UtcNow.AddDays(-31),
            LicenseLevel = LicenseLevel.Level360
        };

        Assert.False(customer.IsInGracePeriod);
    }

    [Fact]
    public void Customer_EffectiveLicenseLevel_ReturnsTotal_DuringGracePeriod()
    {
        var customer = new Customer
        {
            CreatedAt = DateTime.UtcNow.AddDays(-5),
            LicenseLevel = LicenseLevel.Level360
        };

        Assert.Equal(LicenseLevel.Total, customer.EffectiveLicenseLevel);
    }

    [Fact]
    public void Customer_EffectiveLicenseLevel_ReturnsStored_AfterGracePeriod()
    {
        var customer = new Customer
        {
            CreatedAt = DateTime.UtcNow.AddDays(-31),
            LicenseLevel = LicenseLevel.Level360
        };

        Assert.Equal(LicenseLevel.Level360, customer.EffectiveLicenseLevel);
    }

    [Fact]
    public void Customer_EffectiveLicenseLevel_ReturnsTotal_WhenAlreadyTotal()
    {
        var customer = new Customer
        {
            CreatedAt = DateTime.UtcNow.AddDays(-60),
            LicenseLevel = LicenseLevel.Total
        };

        Assert.Equal(LicenseLevel.Total, customer.EffectiveLicenseLevel);
    }

    [Fact]
    public void Customer_IsInGracePeriod_BoundaryExact30Days()
    {
        var customer = new Customer
        {
            CreatedAt = DateTime.UtcNow.AddDays(-30).AddSeconds(-1),
            LicenseLevel = LicenseLevel.Level360
        };

        Assert.False(customer.IsInGracePeriod);
    }

    [Fact]
    public void Customer_GracePeriodDays_Is30()
    {
        Assert.Equal(30, Customer.GracePeriodDays);
    }

    [Fact]
    public void Cluster_IpMismatchPolicy_DefaultValue_IsAllow()
    {
        var cluster = new Cluster();
        Assert.Equal(IpMismatchPolicy.Allow, cluster.IpMismatchPolicy);
    }

    [Fact]
    public void User_OwnedClusters_DefaultValues_AreCorrect()
    {
        var user = new User();
        Assert.Empty(user.OwnedClusters);
    }

    [Fact]
    public void Server_DefaultValues_AreCorrect()
    {
        var server = new Server();

        Assert.Equal(IngestMode.Active, server.IngestMode);
        Assert.False(server.PlatformPaused);
        Assert.Null(server.PinnedIp);
        Assert.Empty(server.Certificates);
        Assert.Empty(server.Incidents);
    }

    [Fact]
    public void Cluster_DefaultOfflineThreshold_Is60()
    {
        var cluster = new Cluster();
        Assert.Equal(60, cluster.OfflineThresholdSeconds);
    }

    [Fact]
    public void AlertRule_DefaultCooldown_Is300()
    {
        var rule = new AlertRule();
        Assert.Equal(300, rule.CooldownSeconds);
    }

    [Fact]
    public void User_CollectionsInitialized()
    {
        var user = new User();
        Assert.NotNull(user.ClusterAccessGrants);
        Assert.NotNull(user.AlertRules);
        Assert.NotNull(user.NotificationChannels);
        Assert.Empty(user.ClusterAccessGrants);
    }

    [Fact]
    public void Incident_CanBeGlobal()
    {
        var incident = new Incident
        {
            Id = Guid.NewGuid(),
            ClusterId = Guid.NewGuid(),
            Type = IncidentType.ServerOffline,
            Severity = AlertSeverity.Crit,
            IsGlobal = true,
            StartedAt = DateTime.UtcNow
        };

        Assert.True(incident.IsGlobal);
        Assert.Null(incident.EndedAt);
    }

    [Fact]
    public void Incident_DefaultValues_AreCorrect()
    {
        var incident = new Incident();

        Assert.Equal(Guid.Empty, incident.Id);
        Assert.Null(incident.ServerId);
        Assert.Null(incident.EndedAt);
        Assert.Null(incident.MetadataJson);
        Assert.NotNull(incident.Events);
        Assert.Empty(incident.Events);
    }

    [Fact]
    public void IncidentEvent_DefaultValues_AreCorrect()
    {
        var evt = new IncidentEvent();

        Assert.Equal(Guid.Empty, evt.Id);
        Assert.Equal(Guid.Empty, evt.IncidentId);
        Assert.Equal(string.Empty, evt.EventType);
        Assert.Equal(string.Empty, evt.Message);
    }

    [Fact]
    public void AuditLog_DefaultValues_AreCorrect()
    {
        var log = new AuditLog();

        Assert.Equal(Guid.Empty, log.Id);
        Assert.Equal(Guid.Empty, log.ClusterId);
        Assert.Equal(string.Empty, log.ActorId);
        Assert.Equal(string.Empty, log.ResourceType);
        Assert.Equal(string.Empty, log.ResourceId);
        Assert.Null(log.MetadataJson);
        Assert.Null(log.Ip);
    }

    [Fact]
    public void ClusterAccessGrant_DefaultValues_AreCorrect()
    {
        var grant = new ClusterAccessGrant();

        Assert.Equal(Guid.Empty, grant.Id);
        Assert.Equal(Guid.Empty, grant.ClusterId);
        Assert.Equal(Guid.Empty, grant.UserId);
        Assert.Equal(ClusterRole.Unspecified, grant.Role);
    }

    [Fact]
    public void EnrollmentOtp_DefaultValues_AreCorrect()
    {
        var otp = new EnrollmentOtp();

        Assert.Equal(Guid.Empty, otp.Id);
        Assert.Equal(Guid.Empty, otp.ClusterId);
        Assert.Null(otp.ServerId);
        Assert.Equal(string.Empty, otp.OtpHash);
        Assert.Equal(OtpType.Unspecified, otp.Type);
        Assert.Null(otp.UsedAt);
    }

    [Fact]
    public void GeoBlock_DefaultValues_AreCorrect()
    {
        var block = new GeoBlock();

        Assert.Equal(Guid.Empty, block.Id);
        Assert.Equal(Guid.Empty, block.CustomerId);
        Assert.Equal(GeoBlockLevel.Unspecified, block.Level);
        Assert.Equal(string.Empty, block.Code);
    }

    [Fact]
    public void NotificationChannel_DefaultValues_AreCorrect()
    {
        var channel = new NotificationChannel();

        Assert.Equal(Guid.Empty, channel.Id);
        Assert.Equal(Guid.Empty, channel.UserId);
        Assert.Equal(NotificationChannelType.Unspecified, channel.Type);
        Assert.Null(channel.ConfigJson);
        Assert.False(channel.Verified);
    }

    [Fact]
    public void ServerCertificate_DefaultValues_AreCorrect()
    {
        var cert = new ServerCertificate();

        Assert.Equal(Guid.Empty, cert.Id);
        Assert.Equal(Guid.Empty, cert.ServerId);
        Assert.Equal(string.Empty, cert.Serial);
        Assert.Null(cert.RevokedAt);
    }

    [Fact]
    public void TelegramLinkToken_DefaultValues_AreCorrect()
    {
        var token = new TelegramLinkToken();

        Assert.Equal(Guid.Empty, token.Id);
        Assert.Equal(Guid.Empty, token.UserId);
        Assert.Equal(string.Empty, token.Token);
        Assert.Null(token.UsedAt);
    }

    [Fact]
    public void User_DefaultValues_AreCorrect()
    {
        var user = new User();

        Assert.Equal(Guid.Empty, user.Id);
        Assert.Equal(string.Empty, user.Email);
        Assert.Equal(string.Empty, user.PasswordHash);
        Assert.Equal(string.Empty, user.Name);
        Assert.False(user.IsPlatformAdmin);
    }

    [Fact]
    public void Cluster_DefaultValues_AreCorrect()
    {
        var cluster = new Cluster();

        Assert.Equal(Guid.Empty, cluster.Id);
        Assert.Equal(Guid.Empty, cluster.OwnerId);
        Assert.Equal(string.Empty, cluster.Name);
        Assert.Null(cluster.MetricWindowConfigJson);
        Assert.Null(cluster.SelectedChartsJson);
        Assert.NotNull(cluster.Servers);
        Assert.Empty(cluster.Servers);
        Assert.NotNull(cluster.AccessGrants);
        Assert.Empty(cluster.AccessGrants);
        Assert.NotNull(cluster.AlertRules);
        Assert.Empty(cluster.AlertRules);
        Assert.NotNull(cluster.Incidents);
        Assert.Empty(cluster.Incidents);
    }

    [Fact]
    public void Server_StringDefaults_AreEmpty()
    {
        var server = new Server();

        Assert.Equal(string.Empty, server.Name);
        Assert.Equal(string.Empty, server.Hostname);
        Assert.Equal(string.Empty, server.Os);
    }

    [Fact]
    public void AlertRule_DefaultValues_AreCorrect()
    {
        var rule = new AlertRule();

        Assert.Equal(Guid.Empty, rule.Id);
        Assert.Equal(Guid.Empty, rule.UserId);
        Assert.Equal(Guid.Empty, rule.ClusterId);
        Assert.Equal(string.Empty, rule.MetricKey);
        Assert.Null(rule.DimensionFilterJson);
        Assert.Equal(AlertComparator.Unspecified, rule.Comparator);
        Assert.False(rule.WarnEnabled);
        Assert.Null(rule.WarnThreshold);
        Assert.False(rule.CritEnabled);
        Assert.Null(rule.CritThreshold);
        Assert.Null(rule.ChannelsJson);
    }

    [Fact]
    public void Incident_SetAndGet_AllProperties()
    {
        var id = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        var serverId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        var incident = new Incident
        {
            Id = id,
            ClusterId = clusterId,
            ServerId = serverId,
            Type = IncidentType.RemovableStorageChange,
            Severity = AlertSeverity.Warn,
            IsGlobal = false,
            StartedAt = now,
            EndedAt = now.AddMinutes(5),
            MetadataJson = "{\"delta\":-500}"
        };

        Assert.Equal(id, incident.Id);
        Assert.Equal(clusterId, incident.ClusterId);
        Assert.Equal(serverId, incident.ServerId);
        Assert.Equal(IncidentType.RemovableStorageChange, incident.Type);
        Assert.Equal(AlertSeverity.Warn, incident.Severity);
        Assert.False(incident.IsGlobal);
        Assert.Equal(now, incident.StartedAt);
        Assert.Equal(now.AddMinutes(5), incident.EndedAt);
    }

    [Fact]
    public void ServerCertificate_SetAndGet_AllProperties()
    {
        var id = Guid.NewGuid();
        var serverId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        var cert = new ServerCertificate
        {
            Id = id,
            ServerId = serverId,
            Serial = "ABCD1234",
            NotBefore = now,
            NotAfter = now.AddYears(1),
            RevokedAt = now.AddMonths(6)
        };

        Assert.Equal(id, cert.Id);
        Assert.Equal(serverId, cert.ServerId);
        Assert.Equal("ABCD1234", cert.Serial);
        Assert.Equal(now, cert.NotBefore);
        Assert.Equal(now.AddYears(1), cert.NotAfter);
        Assert.Equal(now.AddMonths(6), cert.RevokedAt);
    }
}
