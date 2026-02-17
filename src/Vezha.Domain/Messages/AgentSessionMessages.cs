namespace Vezha.Domain.Messages;

public record AgentSessionConnected(
    Guid ServerId,
    Guid ClusterId,
    string SessionId,
    string IngressInstanceId,
    string EffectiveIp,
    DateTime Timestamp
);

public record AgentSessionDisconnected(
    Guid ServerId,
    Guid ClusterId,
    string SessionId,
    string Reason,
    DateTime Timestamp
);

public record AgentPolicyChanged(
    Guid ServerId,
    Guid ClusterId,
    string IngestMode,
    string[] IgnoreReasons,
    DateTime Timestamp
);
