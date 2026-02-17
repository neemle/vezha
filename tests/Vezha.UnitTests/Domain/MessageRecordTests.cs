using Vezha.Domain.Messages;
using Xunit;

namespace Vezha.UnitTests.Domain;

public class MessageRecordTests
{
    [Fact]
    public void TelemetryAccepted_CreatesCorrectly()
    {
        var serverId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        var metrics = new List<MetricPointMessage>
        {
            new("cpu.total", new Dictionary<string, string>(), 42.5)
        };
        var groups = new List<ProcessGroupMessage>();

        var msg = new TelemetryAccepted(serverId, clusterId, "session-1", 1UL, DateTime.UtcNow, metrics, groups);

        Assert.Equal(serverId, msg.ServerId);
        Assert.Equal(clusterId, msg.ClusterId);
        Assert.Equal("session-1", msg.SessionId);
        Assert.Equal(1UL, msg.Seq);
        Assert.Single(msg.Metrics);
        Assert.Empty(msg.ProcessGroups);
    }

    [Fact]
    public void MetricPointMessage_StoresValues()
    {
        var labels = new Dictionary<string, string> { ["host"] = "srv1" };
        var msg = new MetricPointMessage("mem.used", labels, 1024.0);

        Assert.Equal("mem.used", msg.MetricKey);
        Assert.Equal(1024.0, msg.Value);
        Assert.Single(msg.Labels);
        Assert.Equal("srv1", msg.Labels["host"]);
    }

    [Fact]
    public void ProcessGroupMessage_StoresValues()
    {
        var labels = new Dictionary<string, string> { ["name"] = "nginx" };
        var metrics = new List<MetricPointMessage>
        {
            new("cpu.percent", new Dictionary<string, string>(), 5.5)
        };

        var msg = new ProcessGroupMessage("Host", "nginx-group", labels, metrics, true);

        Assert.Equal("Host", msg.GroupKind);
        Assert.Equal("nginx-group", msg.GroupId);
        Assert.True(msg.IsWatched);
        Assert.Single(msg.Metrics);
    }

    [Fact]
    public void AgentSessionConnected_CreatesCorrectly()
    {
        var serverId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        var msg = new AgentSessionConnected(serverId, clusterId, "sess-1", "instance-1", "1.2.3.4", now);

        Assert.Equal(serverId, msg.ServerId);
        Assert.Equal(clusterId, msg.ClusterId);
        Assert.Equal("sess-1", msg.SessionId);
        Assert.Equal("instance-1", msg.IngressInstanceId);
        Assert.Equal("1.2.3.4", msg.EffectiveIp);
        Assert.Equal(now, msg.Timestamp);
    }

    [Fact]
    public void AgentSessionDisconnected_CreatesCorrectly()
    {
        var serverId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        var msg = new AgentSessionDisconnected(serverId, clusterId, "sess-1", "timeout", now);

        Assert.Equal("timeout", msg.Reason);
    }

    [Fact]
    public void IncidentStarted_CreatesCorrectly()
    {
        var incidentId = Guid.NewGuid();
        var clusterId = Guid.NewGuid();
        var serverId = Guid.NewGuid();

        var msg = new IncidentStarted(incidentId, clusterId, serverId,
            "MetricAlert", "Crit", false, "{\"key\":\"val\"}", DateTime.UtcNow);

        Assert.Equal(incidentId, msg.IncidentId);
        Assert.Equal("MetricAlert", msg.Type);
        Assert.Equal("Crit", msg.Severity);
        Assert.False(msg.IsGlobal);
    }

    [Fact]
    public void NotificationRequest_CreatesCorrectly()
    {
        var msg = new NotificationRequest(
            Guid.NewGuid(), Guid.NewGuid(), "email",
            "Test Subject", "Test Body", "{}", DateTime.UtcNow);

        Assert.Equal("email", msg.ChannelType);
        Assert.Equal("Test Subject", msg.Subject);
        Assert.Equal("Test Body", msg.Body);
    }

    [Fact]
    public void NotificationResult_CreatesCorrectly()
    {
        var notificationId = Guid.NewGuid();
        var msg = new NotificationResult(notificationId, true, null, DateTime.UtcNow);

        Assert.Equal(notificationId, msg.NotificationId);
        Assert.True(msg.Success);
        Assert.Null(msg.Error);
    }

    [Fact]
    public void AuditAppend_CreatesCorrectly()
    {
        var msg = new AuditAppend(
            Guid.NewGuid(), "User", Guid.NewGuid().ToString(),
            "ServerCreated", "Server", Guid.NewGuid().ToString(),
            "{}", "10.0.0.1", DateTime.UtcNow);

        Assert.Equal("User", msg.ActorType);
        Assert.Equal("ServerCreated", msg.Action);
    }

    [Fact]
    public void UserSessionEventMessage_CreatesCorrectly()
    {
        var msg = new UserSessionEventMessage(
            Guid.NewGuid(), Guid.NewGuid(), "session-1",
            "Login", "admin", "ssh", "192.168.1.1", "12345", DateTime.UtcNow);

        Assert.Equal("Login", msg.EventType);
        Assert.Equal("admin", msg.Username);
        Assert.Equal("ssh", msg.Method);
    }

    [Fact]
    public void RemovableStorageEventMessage_CreatesCorrectly()
    {
        var msg = new RemovableStorageEventMessage(
            Guid.NewGuid(), Guid.NewGuid(), "session-1",
            "Mounted", "usb-001", "/mnt/usb", "ext4",
            32000000000L, 16000000000L, -500000000L, true, DateTime.UtcNow);

        Assert.Equal("Mounted", msg.EventType);
        Assert.Equal("usb-001", msg.DeviceId);
        Assert.Equal(-500000000L, msg.FreeDeltaBytes);
        Assert.True(msg.FreeDeltaAvailable);
    }
}
