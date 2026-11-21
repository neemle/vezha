/**
 * VEZHA-217: the cluster roles the BACKEND lets through each server gate, so a screen shows
 * only the actions the caller may perform. The server stays the authority (a refusal is a
 * 403 with its own text); this only stops the UI from offering what it will refuse.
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

/** The answer of `GET /api/clusters/{id}/my-role`. */
export interface MyRole {
  role: string | null;
  isPlatformAdmin: boolean;
}

/** Whether `me` passes a server gate whose lowest roles are `allowed`. No answer: no. */
export function roleAllows(me: MyRole | null, allowed: readonly string[]): boolean {
  if (!me) return false;
  return me.isPlatformAdmin || (me.role !== null && allowed.includes(me.role));
}
