namespace Vezha.BusinessApi.Dtos;

public record AdminDashboardSnapshot(
    int TotalUsers,
    int TotalCustomers,
    int TotalClusters,
    int TotalServers,
    long OnlineServers,
    Dictionary<string, int> ServersByLicense,
    long ActiveTerminalSessions,
    long ActiveVncSessions
);
