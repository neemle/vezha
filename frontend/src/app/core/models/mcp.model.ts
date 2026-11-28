/**
 * VEZHA-25 wave A (slice A6): the shapes of the MCP administration API, typed from
 * `rust-backend/crates/vezha-backend/src/swagger.json` (the `MCP` tag and `McpServerSettings`).
 * All routes are under `/api`, JSON, camelCase.
 */

/** The mode of a server. `full` exists on the wire; no tool consumes it in wave A. */
export type McpMode = 'off' | 'read' | 'full';

/** The level of a token. `read` is the only level that can be granted in wave A. */
export type McpTokenLevel = 'read';

export type McpTokenStatus = 'active' | 'expired' | 'revoked';

/** `GET /api/clusters/{cid}/servers/{sid}/mcp` and the answer of the `PUT`. */
export interface McpServerSettings {
  serverId: string;
  serverName: string;
  mode: McpMode;
  /** What the next call sees: `full` only while its time box runs, else `read`. */
  effectiveMode: McpMode;
  fullUntil: string | null;
  fullActive: boolean;
  /** The cloud roots; the agent intersects them with its host roots. Empty means no file access. */
  roots: string[];
  updatedAt: string | null;
  updatedBy: string | null;
  agentCapable: boolean;
  identityVerified: boolean;
  platformPaused: boolean;
}

/** The body of `PUT .../servers/{sid}/mcp`. */
export interface McpServerSettingsUpdate {
  mode: McpMode;
  /** Absent leaves the roots as they are. */
  roots?: string[];
  /** Mode `full` only (1..480, default 60). */
  fullForMinutes?: number;
  /** Mode `full` only: the name of the server, typed. */
  confirmServerName?: string;
}

export type McpProbeState = 'ok' | 'disabled' | 'unsupported_platform' | 'error' | 'unreadable';

/** `GET .../servers/{sid}/mcp/probe`: the agent's own statement (counts and limits, never a path). */
export interface McpProbeResult {
  serverId: string;
  reachable: boolean;
  state: McpProbeState;
  reason: string | null;
  rootCount: number | null;
  maxReadBytes: number | null;
  maxListEntries: number | null;
  platformSupported: boolean | null;
  capabilities: string[];
}

export interface McpTokenServer {
  serverId: string;
  level: string;
}

/** One row of `GET /api/clusters/{cid}/mcp/tokens`: never the token, never its hash. */
export interface McpTokenSummary {
  id: string;
  name: string;
  /** The first 10 characters of the token (`vzm_` and the public id, no bit of the secret). */
  prefix: string;
  level: McpTokenLevel | 'full' | null;
  servers: McpTokenServer[];
  createdBy: string;
  createdAt: string;
  expiresAt: string;
  lastUsedAt: string | null;
  lastUsedIp: string | null;
  revokedAt: string | null;
  status: McpTokenStatus;
}

export interface McpTokenList {
  tokens: McpTokenSummary[];
  activeCount: number;
  /** 20 */
  limit: number;
}

/** The body of `POST /api/clusters/{cid}/mcp/tokens`. */
export interface McpTokenCreate {
  name: string;
  serverIds: string[];
  level?: McpTokenLevel;
  expiresInSeconds?: number;
}

/**
 * The answer of the mint (201). `token` is in this answer ONLY (`Cache-Control: no-store`): the
 * component that receives it shows it once and clears it when the dialog closes.
 */
export interface McpTokenCreated {
  id: string;
  name: string;
  token: string;
  prefix: string;
  level: McpTokenLevel;
  serverIds: string[];
  expiresAt: string;
  expiresInSeconds: number;
}

export interface McpRevokeAllResult {
  revoked: number;
}
