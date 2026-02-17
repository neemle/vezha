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
}

export interface OtpResponse {
  otp: string;
  expiresAt: string;
  serverId: string | null;
}

export interface UpdateServerDto {
  name?: string;
  ingestMode?: string;
}

export interface PauseServerDto {
  platformPaused: boolean;
}
