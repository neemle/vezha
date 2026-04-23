export interface Server {
  id: string;
  clusterId: string;
  name: string;
  hostname: string;
  os: string;
  pinnedIp: string | null;
  platformPaused: boolean;
  ingestMode: string;
  createdAt: string;
  effectiveLicenseLevel: string;
  alias: string | null;
  agentVersion: string | null;
  latestAgentVersion: string;
  arch: string | null;
  lastIp: string | null;
  /** True when the agent sees host-installed nginx/apache/traefik or a
   *  container with a bind-mounted access log. Absent when no telemetry
   *  has been ingested yet. */
  webNativeDetected?: boolean;
  /** True when the agent sees at least one classified web-server
   *  container whose access log is stdout-only (needs Stream Web). */
  webStreamDetected?: boolean;
  /** Display keys for the streamed containers, for the Stream Web page. */
  webStreamContainers?: string[];
  /** Servers / containers where a web server was detected running but
   *  access logging is intentionally disabled (logs → /dev/null or
   *  access_log off). UI surfaces these so the operator knows the app
   *  is live but generates no data for Web Stats / Stream Web. */
  webLogsDisabled?: string[];
}

export interface OtpResponse {
  otp: string;
  expiresAt: string;
  serverId: string | null;
}

export interface UpdateServerDto {
  name?: string;
  ingestMode?: string;
  alias?: string;
}

export interface PauseServerDto {
  platformPaused: boolean;
}

export interface UpgradeAgentResponse {
  accepted: boolean;
  targetVersion: string;
  downloadUrl: string;
  expectedSha256: string;
  fileSize: number;
}
