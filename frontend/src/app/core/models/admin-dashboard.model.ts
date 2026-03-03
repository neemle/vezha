export interface AdminDashboardSnapshot {
  totalUsers: number;
  totalAdmins: number;
  totalCustomers: number;
  totalClusters: number;
  totalServers: number;
  onlineServers: number;
  serversByLicense: Record<string, number>;
  activeTerminalSessions: number;
  activeVncSessions: number;
}
