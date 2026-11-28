import { Injectable } from '@angular/core';
import { Observable } from 'rxjs';
import { ApiService } from './api.service';
import {
  McpProbeResult,
  McpRevokeAllResult,
  McpServerSettings,
  McpServerSettingsUpdate,
  McpTokenCreate,
  McpTokenCreated,
  McpTokenList,
} from '../models/mcp.model';

/**
 * VEZHA-25 wave A (A6): the seven routes of the MCP administration, typed from `swagger.json`.
 * Every route needs the signed-in user (Keycloak session); an MCP token is never a credential
 * here. The server is the authority on roles: the UI shows a control only to the roles the
 * backend passes (`core/utils/server-roles.ts`) and still maps the 403 codes
 * (`core/utils/mcp-errors.ts`).
 *
 * Ids go into the path as they are: the backend answers 400 `0x00FF0006` to a value that is no
 * uuid, and a caller that holds one never builds it from user input.
 */
@Injectable({ providedIn: 'root' })
export class McpApiService {
  private readonly api: ApiService;

  constructor(api: ApiService) {
    this.api = api;
  }

  private tokensPath(clusterId: string): string {
    return `/api/clusters/${encodeURIComponent(clusterId)}/mcp`;
  }

  private serverPath(clusterId: string, serverId: string): string {
    return `/api/clusters/${encodeURIComponent(clusterId)}/servers/${encodeURIComponent(serverId)}/mcp`;
  }

  /** Owner or Admin by the ordinary ladder (a platform admin and a legacy grant holder pass). */
  listTokens(clusterId: string): Observable<McpTokenList> {
    return this.api.get<McpTokenList>(`${this.tokensPath(clusterId)}/tokens`);
  }

  /**
   * An EXPLICIT Admin or Owner member. 201 carries the token ONCE: the caller must not log,
   * store or put it anywhere but the one-time dialog.
   */
  createToken(clusterId: string, body: McpTokenCreate): Observable<McpTokenCreated> {
    return this.api.post<McpTokenCreated>(`${this.tokensPath(clusterId)}/tokens`, body);
  }

  /** 204, also for a token that is already revoked. */
  revokeToken(clusterId: string, tokenId: string): Observable<void> {
    return this.api.delete<void>(`${this.tokensPath(clusterId)}/tokens/${encodeURIComponent(tokenId)}`);
  }

  revokeAll(clusterId: string): Observable<McpRevokeAllResult> {
    return this.api.post<McpRevokeAllResult>(`${this.tokensPath(clusterId)}/revoke-all`, {});
  }

  getServerSettings(clusterId: string, serverId: string): Observable<McpServerSettings> {
    return this.api.get<McpServerSettings>(this.serverPath(clusterId, serverId));
  }

  /**
   * `mode: "off"` with no `roots`: Owner or Admin by the ordinary ladder. `read`, or any `roots`:
   * an EXPLICIT Admin or Owner member. `full`: the EXPLICIT cluster Owner.
   */
  putServerSettings(
    clusterId: string,
    serverId: string,
    body: McpServerSettingsUpdate,
  ): Observable<McpServerSettings> {
    return this.api.put<McpServerSettings>(this.serverPath(clusterId, serverId), body);
  }

  /** Asks the agent: may take up to 30 s (the agent's wait), so a caller shows a spinner and a timeout. */
  probe(clusterId: string, serverId: string): Observable<McpProbeResult> {
    return this.api.get<McpProbeResult>(`${this.serverPath(clusterId, serverId)}/probe`);
  }
}
