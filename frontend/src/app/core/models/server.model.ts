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
  /** VEZHA-208 E-UX1: why the agent of this server is told to ignore its telemetry although the server
   *  is online. Absent while the server ingests (and from a backend that does not know the field).
   *  Geo and address decisions are per
   *  connection and are not reflected. */
  ingestBlockedReason?: IngestBlockedReason;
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
  /** True when the agent detects a graphical session on the host
   *  (X11/Wayland on Linux, always true on Windows & macOS).
   *  `undefined` for legacy agents or servers that haven't connected
   *  since the capability was added — UI treats absent as "unknown"
   *  and keeps the Remote Desktop button visible.
   *  Only explicit `false` hides it. */
  hasGui?: boolean;
}

/** The reasons a server can tell for a not-ingesting agent (`ingestBlockedReason`). `ownerBlocked`: the
 *  cluster's owner is blocked, deleted or paused, so the agent is refused (E-UX2). `licenceUnknown`: the
 *  licence lookup failed and nothing else blocks the server, so it is not known whether it ingests. */
export type IngestBlockedReason =
  | 'ownerBlocked'
  | 'licenceRequired'
  | 'licenceUnknown'
  | 'platformPaused'
  | 'ignoreMode';

export interface OtpResponse {
  otp: string;
  expiresAt: string;
  /** Reconnect code only: the server the code is for (the backend sends it since E-UX3; before it the
   *  answer had no such field, so the page never decides the kind of a code from this field alone).
   *  Absent on a join code. */
  serverId?: string | null;
  /** VEZHA-208 E-UX1, join code only: this code voided a code that was still valid (a cluster holds one
   *  outstanding join code). Absent on a reconnect code and from a backend that does not say. */
  replacedPrevious?: boolean;
  /** Join code only, with `replacedPrevious`: when the voided code would have expired. Never the code. */
  previousExpiresAt?: string;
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
