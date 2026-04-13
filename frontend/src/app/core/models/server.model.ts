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
