/**
 * VEZHA-211: the cluster roles the BACKEND lets through the gates of the integrity and forensic
 * WRITE routes, so the integrity page and the web-stats page offer only what the caller may do.
 * The server stays the authority (a refusal is a 403 with its own text, which the pages show);
 * this only stops the UI from offering what it will refuse.
 *
 * Backend gates (rust-backend/crates/vezha-backend/src/main.rs, `cluster_role_rank`):
 * - Owner, Admin and Manager (rank <= 3): `verify_server_forensics_write_access`, 403 0x000B000B:
 *   create a watch, run a snapshot now, start / delete a diff, start / delete a forensic report.
 * - Owner and Admin (rank <= 2): `verify_server_integrity_admin_access`, 403 0x000B000E: update a
 *   watch, delete a watch, reset a baseline (the three operations that can blind the monitoring).
 * A platform admin passes every one of them.
 *
 * The names and the shape (`SERVER_ADMIN_ROLES`, `SERVER_MANAGER_ROLES`, `MyRole`, `roleAllows`)
 * are those of VEZHA-217's `core/utils/server-roles.ts`, which is not on this branch yet: once it
 * is, replace the imports of this file with that one and delete this file.
 */
export const SERVER_ADMIN_ROLES: readonly string[] = ['Owner', 'Admin'];
export const SERVER_MANAGER_ROLES: readonly string[] = ['Owner', 'Admin', 'Manager'];

/** The answer of `GET /api/clusters/{id}/my-role`. */
export interface MyRole {
  role: string | null;
  isPlatformAdmin: boolean;
}

/** Whether `me` passes a server gate whose lowest roles are `allowed`. No answer: no (fail closed). */
export function roleAllows(me: MyRole | null, allowed: readonly string[]): boolean {
  if (!me) return false;
  return me.isPlatformAdmin || (me.role !== null && allowed.includes(me.role));
}
