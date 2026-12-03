import { MyRole, roleAllows } from './server-roles';

/**
 * VEZHA-208 S7c: who may do what with the cluster notification channels. Mirrors the role table of
 * rust-backend/TESTING.md `## VEZHA-208 S7b-2` section 5 (`http/notification_channels.rs`):
 *
 * | role             | list, get, history | create | update, delete, test send |
 * |------------------|--------------------|--------|---------------------------|
 * | Owner, Admin     | yes                | yes    | yes                       |
 * | Manager          | yes                | yes    | only a channel it created |
 * | Viewer, outsider | no                 | no     | no                        |
 *
 * A platform admin, the cluster owner and a legacy access-grant holder rank as Owner. A channel
 * whose creator's account is gone (`createdBy` null) is changed by an Admin or above only. The
 * server is the authority (403 `0x00110002` / `0x00110016`); this only stops the page from
 * offering what the server will refuse.
 */
export const CHANNEL_USE_ROLES: readonly string[] = ['Owner', 'Admin', 'Manager'];
export const CHANNEL_MODIFY_ANY_ROLES: readonly string[] = ['Owner', 'Admin'];

/** List, read, create (and read the delivery log). */
export function mayUseChannels(me: MyRole | null, grantHolder = false): boolean {
  return roleAllows(me, CHANNEL_USE_ROLES, grantHolder);
}

/** Update, delete and test-send one channel. */
export function mayModifyChannel(
  me: MyRole | null,
  grantHolder: boolean,
  createdBy: string | null,
  userId: string | null,
): boolean {
  if (roleAllows(me, CHANNEL_MODIFY_ANY_ROLES, grantHolder)) return true;
  // Manager: only its own channel (and only while it is still a Manager or above)
  return (
    roleAllows(me, CHANNEL_USE_ROLES, grantHolder) &&
    createdBy !== null &&
    userId !== null &&
    createdBy === userId
  );
}
