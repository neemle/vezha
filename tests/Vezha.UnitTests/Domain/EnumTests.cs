using Vezha.Domain.Enums;
using Xunit;

namespace Vezha.UnitTests.Domain;

public class EnumTests
{
    [Theory]
    [InlineData("Level360", LicenseLevel.Level360)]
    [InlineData("Level720", LicenseLevel.Level720)]
    [InlineData("Total", LicenseLevel.Total)]
    public void LicenseLevel_ParsesCorrectly(string value, LicenseLevel expected)
    {
        Assert.True(Enum.TryParse<LicenseLevel>(value, true, out var result));
        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData("Active", IngestMode.Active)]
    [InlineData("Ignore", IngestMode.Ignore)]
    public void IngestMode_ParsesCorrectly(string value, IngestMode expected)
    {
        Assert.True(Enum.TryParse<IngestMode>(value, true, out var result));
        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData("Reject", IpMismatchPolicy.Reject)]
    [InlineData("Ignore", IpMismatchPolicy.Ignore)]
    [InlineData("Allow", IpMismatchPolicy.Allow)]
    public void IpMismatchPolicy_ParsesCorrectly(string value, IpMismatchPolicy expected)
    {
        Assert.True(Enum.TryParse<IpMismatchPolicy>(value, true, out var result));
        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData("Above", AlertComparator.Above)]
    [InlineData("Below", AlertComparator.Below)]
    public void AlertComparator_ParsesCorrectly(string value, AlertComparator expected)
    {
        Assert.True(Enum.TryParse<AlertComparator>(value, true, out var result));
        Assert.Equal(expected, result);
    }

    [Fact]
    public void ClusterRole_HasCorrectValues()
    {
        Assert.Equal(1, (int)ClusterRole.Owner);
        Assert.Equal(2, (int)ClusterRole.Admin);
        Assert.Equal(3, (int)ClusterRole.Manager);
        Assert.Equal(4, (int)ClusterRole.Viewer);
    }

    [Fact]
    public void IncidentType_HasAllExpectedValues()
    {
        Assert.True(Enum.IsDefined(typeof(IncidentType), IncidentType.ServerOffline));
        Assert.True(Enum.IsDefined(typeof(IncidentType), IncidentType.RemovableStorageChange));
        Assert.True(Enum.IsDefined(typeof(IncidentType), IncidentType.MetricAlert));
    }

    [Theory]
    [InlineData("Warn", AlertSeverity.Warn)]
    [InlineData("Crit", AlertSeverity.Crit)]
    public void AlertSeverity_ParsesCorrectly(string value, AlertSeverity expected)
    {
        Assert.True(Enum.TryParse<AlertSeverity>(value, true, out var result));
        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData("Email", NotificationChannelType.Email)]
    [InlineData("Telegram", NotificationChannelType.Telegram)]
    public void NotificationChannelType_ParsesCorrectly(string value, NotificationChannelType expected)
    {
        Assert.True(Enum.TryParse<NotificationChannelType>(value, true, out var result));
        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData("Join", OtpType.Join)]
    [InlineData("Reconnect", OtpType.Reconnect)]
    public void OtpType_ParsesCorrectly(string value, OtpType expected)
    {
        Assert.True(Enum.TryParse<OtpType>(value, true, out var result));
        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData("Continent", GeoBlockLevel.Continent)]
    [InlineData("Country", GeoBlockLevel.Country)]
    [InlineData("Subdivision", GeoBlockLevel.Subdivision)]
    [InlineData("City", GeoBlockLevel.City)]
    public void GeoBlockLevel_ParsesCorrectly(string value, GeoBlockLevel expected)
    {
        Assert.True(Enum.TryParse<GeoBlockLevel>(value, true, out var result));
        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData("Admitted", AdmissionStatus.Admitted)]
    [InlineData("Rejected", AdmissionStatus.Rejected)]
    public void AdmissionStatus_ParsesCorrectly(string value, AdmissionStatus expected)
    {
        Assert.True(Enum.TryParse<AdmissionStatus>(value, true, out var result));
        Assert.Equal(expected, result);
    }

    [Fact]
    public void RejectionReason_HasAllExpectedValues()
    {
        Assert.True(Enum.IsDefined(typeof(RejectionReason), RejectionReason.InvalidCert));
        Assert.True(Enum.IsDefined(typeof(RejectionReason), RejectionReason.ServerNotFound));
        Assert.True(Enum.IsDefined(typeof(RejectionReason), RejectionReason.IpMismatchRejected));
        Assert.True(Enum.IsDefined(typeof(RejectionReason), RejectionReason.ClusterDisabled));
    }

    [Fact]
    public void IgnoreReason_HasAllExpectedValues()
    {
        Assert.True(Enum.IsDefined(typeof(IgnoreReason), IgnoreReason.LicenseExpired));
        Assert.True(Enum.IsDefined(typeof(IgnoreReason), IgnoreReason.PlatformPaused));
        Assert.True(Enum.IsDefined(typeof(IgnoreReason), IgnoreReason.GeoBlocked));
        Assert.True(Enum.IsDefined(typeof(IgnoreReason), IgnoreReason.IpMismatch));
    }

    [Fact]
    public void ActorType_HasAllExpectedValues()
    {
        Assert.True(Enum.IsDefined(typeof(ActorType), ActorType.User));
        Assert.True(Enum.IsDefined(typeof(ActorType), ActorType.System));
        Assert.True(Enum.IsDefined(typeof(ActorType), ActorType.Agent));
        Assert.True(Enum.IsDefined(typeof(ActorType), ActorType.PlatformAdmin));
    }

    [Fact]
    public void AuditAction_HasExpectedCount()
    {
        var values = Enum.GetValues<AuditAction>();
        Assert.Equal(53, values.Length);
    }

    [Theory]
    [InlineData("Enroll", AuditAction.Enroll)]
    [InlineData("Connect", AuditAction.Connect)]
    [InlineData("LicenseChange", AuditAction.LicenseChange)]
    [InlineData("GeoBlockChange", AuditAction.GeoBlockChange)]
    [InlineData("ServiceStart", AuditAction.ServiceStart)]
    [InlineData("ServiceStop", AuditAction.ServiceStop)]
    [InlineData("ServiceRestart", AuditAction.ServiceRestart)]
    [InlineData("DockerContainerStart", AuditAction.DockerContainerStart)]
    [InlineData("DockerContainerStop", AuditAction.DockerContainerStop)]
    [InlineData("DockerContainerRestart", AuditAction.DockerContainerRestart)]
    [InlineData("DockerContainerLogs", AuditAction.DockerContainerLogs)]
    [InlineData("DockerExecSessionStarted", AuditAction.DockerExecSessionStarted)]
    [InlineData("DockerExecSessionEnded", AuditAction.DockerExecSessionEnded)]
    [InlineData("DockerImagePrune", AuditAction.DockerImagePrune)]
    [InlineData("LicenseDelete", AuditAction.LicenseDelete)]
    public void AuditAction_ParsesCorrectly(string value, AuditAction expected)
    {
        Assert.True(Enum.TryParse<AuditAction>(value, true, out var result));
        Assert.Equal(expected, result);
    }

    [Fact]
    public void AllEnums_HaveUnspecifiedAsZero()
    {
        Assert.Equal(0, (int)LicenseLevel.Unspecified);
        Assert.Equal(0, (int)IngestMode.Unspecified);
        Assert.Equal(0, (int)IpMismatchPolicy.Unspecified);
        Assert.Equal(0, (int)AlertComparator.Unspecified);
        Assert.Equal(0, (int)ClusterRole.Unspecified);
        Assert.Equal(0, (int)IncidentType.Unspecified);
        Assert.Equal(0, (int)AlertSeverity.Unspecified);
        Assert.Equal(0, (int)NotificationChannelType.Unspecified);
        Assert.Equal(0, (int)OtpType.Unspecified);
        Assert.Equal(0, (int)GeoBlockLevel.Unspecified);
        Assert.Equal(0, (int)AdmissionStatus.Unspecified);
        Assert.Equal(0, (int)RejectionReason.Unspecified);
        Assert.Equal(0, (int)IgnoreReason.Unspecified);
        Assert.Equal(0, (int)ActorType.Unspecified);
        Assert.Equal(0, (int)AuditAction.Unspecified);
    }
}
