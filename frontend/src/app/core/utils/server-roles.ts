import { InjectionToken } from '@angular/core';
import { HttpErrorResponse } from '@angular/common/http';

/**
 * VEZHA-217: the cluster roles the BACKEND lets through each server gate, so a screen shows
 * only the actions the caller may perform. The server stays the authority (a refusal is a
 * 403 with its own text); this only stops the UI from offering what it will refuse. One home
 * for the lists and the grant-holder rule, shared by the server list (VEZHA-227) and the
 * container list.
 *
 * Backend gates (rust-backend/crates/vezha-backend/src/main.rs, `cluster_role_rank`):
 * - Owner and Admin (rank <= 2): `verify_server_admin_access` (terminal, VNC, docker exec,
 *   0x000B0009) and `verify_server_container_logs_access` (container logs, 0x000B000C).
 * - Owner, Admin and Manager (rank <= 3): `verify_server_manager_access` (start / stop /
 *   restart a service or container and prune images, 0x000B000A).
 * A platform admin passes every one of them.
 */
export const SERVER_ADMIN_ROLES: readonly string[] = ['Owner', 'Admin'];
export const SERVER_MANAGER_ROLES: readonly string[] = ['Owner', 'Admin', 'Manager'];

/**
 * VEZHA-198: whether the agent can start, stop or restart a service. It cannot today: the agent
 * has no arm for proto commands 1 / 10 / 11, and the backend answers a fixed 501 ("service
 * control is not implemented by the agent", code 0x00030030) on the three service-control
 * routes. While this is `false` the Services page offers no start / stop / restart button (the
 * list stays). Set it to `true` when the agent implements service control; the buttons then
 * show to `SERVER_MANAGER_ROLES` only (the backend's 0x000B000A gate).
 */
export const SERVICE_CONTROL_AVAILABLE = false;

/**
 * `SERVICE_CONTROL_AVAILABLE` as the Services page reads it. The default IS the constant; the
 * token exists so a test can provide `true` (the Angular unit-test builder does not support
 * `vi.mock` of a relative module, and a module `const` cannot be flipped otherwise), which keeps
 * the day-the-agent-implements-it behaviour (buttons for Manager and above, never a Viewer) proven.
 */
export const SERVICE_CONTROL_AVAILABLE_TOKEN = new InjectionToken<boolean>(
  'SERVICE_CONTROL_AVAILABLE',
  { providedIn: 'root', factory: () => SERVICE_CONTROL_AVAILABLE },
);

/** Cluster roles that may CREATE an alert rule, an alert rule group or a process favorite
 *  (VEZHA-105): Manager or higher. Mirrors `CLUSTER_OBJECT_CREATE_MIN_ROLE = "Manager"` in the
 *  backend (POST alert-rules, alert-rule-groups, process-favorites answer 403 to a Viewer);
 *  reverting that constant to "Viewer" means adding 'Viewer' here. A platform admin and a legacy
 *  access-grant holder (ranked as Owner) pass it too. */
export const ALERT_OBJECT_CREATE_ROLES: readonly string[] = ['Owner', 'Admin', 'Manager'];

/** Cluster roles that may mint a join / reconnect OTP: Admin and above on the ladder
 *  Owner > Admin > Manager > Viewer. Mirrors `OTP_MINT_MIN_ROLE = "Admin"` (VEZHA-197); a
 *  product decision to let Managers mint is a change of that constant AND this list. A
 *  separate list from `SERVER_ADMIN_ROLES` on purpose: the backend has several Admin gates
 *  (a hard-coded Admin for pause / upgrade / delete, `OTP_MINT_MIN_ROLE` for the OTP routes,
 *  `verify_server_admin_access` for remote control) that can move independently. */
export const OTP_MINT_ROLES: readonly string[] = ['Owner', 'Admin'];

/** Cluster roles that may open the Terminal and Remote Desktop tunnels (VEZHA-227). Mirrors
 *  `verify_server_admin_access` (code 0x000B0009, "Admin or Owner role required for
 *  remote-control sessions") behind `ws_terminal` and `ws_vnc`. A list of its own because it
 *  is its own backend gate (see `OTP_MINT_ROLES`). Processes and Live View are NOT in this
 *  family: their route (`live-telemetry`) only needs membership. */
export const REMOTE_CONTROL_ROLES: readonly string[] = ['Owner', 'Admin'];

/** Cluster roles that may read the cluster audit log (VEZHA-207). Mirrors `get_audit_by_cluster`
 *  (`GET /api/clusters/{id}/audit`), which answers 403 code 0x00070005 ("Admin or Owner role
 *  required to read the audit log") to a Viewer or Manager. A platform admin and a legacy
 *  access-grant holder (ranked as Owner) pass it too; `roleAllows` covers both. A list of its
 *  own because it is its own backend gate (see `OTP_MINT_ROLES`). */
export const AUDIT_READ_ROLES: readonly string[] = ['Owner', 'Admin'];

/**
 * VEZHA-25 wave A (A6): who sees which MCP control. Mirrors `mcp/admin.rs` (`admin_gate`,
 * `Need::Manage` / `Need::Grant` / `Need::GrantFull`; rust-backend/TESTING.md, slice A4) and the
 * orchestrator decisions ce76b99b and 28abf3c7.
 *
 * - `MCP_MANAGE_ROLES`: list, read the settings, probe, revoke one token, revoke all and switch a
 *   mode to `off`: Owner or Admin by the ORDINARY ladder, so `roleAllows` applies (a platform
 *   admin and a legacy grant holder pass).
 * - `MCP_GRANT_ROLES`: mint a token, set mode `read`, edit the cloud roots: an EXPLICIT Admin or
 *   Owner membership. A platform admin or a grant holder who is not a member is refused
 *   (0x00100018), so `explicitRoleAllows` applies, never `roleAllows`.
 * - `MCP_FULL_ROLES`: mode `full`: the EXPLICIT cluster Owner (0x00100019 for an Admin). Not
 *   reachable in wave A (`MCP_FULL_OFFERED`).
 * `my-role` answers the EXPLICIT membership role (`Owner` for the cluster's owner, the member row
 * otherwise, `null` for a platform admin who is not a member).
 */
export const MCP_MANAGE_ROLES: readonly string[] = ['Owner', 'Admin'];
export const MCP_GRANT_ROLES: readonly string[] = ['Owner', 'Admin'];
export const MCP_FULL_ROLES: readonly string[] = ['Owner'];

/**
 * Whether the UI OFFERS mode `full` (and the typed server name, the time box). It does not in wave
 * A: the API accepts only the level `read` for a token and no tool uses `full`. The Owner may set
 * it through the API (time-boxed); the UI shows it as unavailable and, for a server that has it,
 * lets an Admin or Owner lower it. Wave C flips this constant.
 */
export const MCP_FULL_OFFERED = false;

/** `MCP_FULL_OFFERED` as the MCP card reads it (see `SERVICE_CONTROL_AVAILABLE_TOKEN`). */
export const MCP_FULL_OFFERED_TOKEN = new InjectionToken<boolean>('MCP_FULL_OFFERED', {
  providedIn: 'root',
  factory: () => MCP_FULL_OFFERED,
});

/** The answer of `GET /api/clusters/{id}/my-role`. */
export interface MyRole {
  role: string | null;
  isPlatformAdmin: boolean;
}

/**
 * Whether `my-role` failed the way only a legacy access-grant holder fails. `my-role` answers
 * 403 to a caller who is neither owner, member nor platform admin; a screen that already
 * loaded the server (or the cluster's server list) before asking can only have such a caller
 * if they hold a legacy access grant, whom every backend gate ranks as Owner
 * (`get_caller_cluster_role_db`, TASK-039-J). Any other failure (500, 404, network) is not
 * this: it offers nothing gated. Only call it once the screen's own data loaded.
 */
export function isGrantHolderAnswer(err: unknown): boolean {
  return err instanceof HttpErrorResponse && err.status === 403;
}

/**
 * Whether `me` passes a server gate whose lowest roles are `allowed`: a platform admin and a
 * listed role do; a confirmed legacy grant holder (`grantHolder`, see `isGrantHolderAnswer`)
 * does as Owner would. No answer and not a grant holder: no.
 */
export function roleAllows(
  me: MyRole | null,
  allowed: readonly string[],
  grantHolder = false,
): boolean {
  if (me && (me.isPlatformAdmin || (me.role !== null && allowed.includes(me.role)))) {
    return true;
  }
  return grantHolder && allowed.includes('Owner');
}

/**
 * Whether `me` holds one of `allowed` by EXPLICIT membership (`my-role`'s `role`: the cluster's
 * owner or a member row). A platform admin and a legacy grant holder do NOT pass by derivation: a
 * platform admin who is not a member has `role: null`, and one who is a Viewer member is a Viewer
 * here. Used for the MCP controls the backend gates on `repo::explicit_role` (mint, `read`,
 * roots, `full`).
 */
export function explicitRoleAllows(me: MyRole | null, allowed: readonly string[]): boolean {
  return me !== null && me.role !== null && allowed.includes(me.role);
}
