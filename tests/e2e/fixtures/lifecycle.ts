import { existsSync, readFileSync, rmSync, rmdirSync } from 'node:fs';
import { join } from 'node:path';

/**
 * The lifecycle of the Keycloak test users of one run, and of the secrets the run keeps on disk
 * (VEZHA_E2E TL notes, run8-r3notes). This module has NO imports besides Node's own and takes the
 * Keycloak admin API as a parameter: `scripts/guards.test.mjs` runs it against a fake admin API
 * (a test of the behaviour, not of the text of the source), and global teardown / setup call it
 * with the real one (`fixtures/stack.ts`). Keep it free of TypeScript-only constructs that Node's
 * type stripping cannot erase (enums, namespaces, parameter properties).
 *
 * What identifies a user as one of THIS suite's, and of which run:
 *   * the user name starts with `r3-` and the e-mail ends with `@example.test` (the fixture makes
 *     both), and
 *   * the attribute `vezha_e2e_run` holds the id of the run that created it (generated once per
 *     run in global setup, kept in the state directory).
 * Teardown deletes the users recorded by id plus the users that carry THIS run's id. The sweeper
 * of global setup deletes only users with the attribute, of ANOTHER run, older than a grace
 * period (default 30 minutes, never 0), so a concurrent run on a shared Keycloak, whose users are
 * minutes old, is not touched, and a user someone made by hand with an `r3-` name is not either.
 */

export const USER_PREFIX = 'r3-';
export const USER_EMAIL_DOMAIN = '@example.test';
export const RUN_ATTRIBUTE = 'vezha_e2e_run';
export const DEFAULT_SWEEP_GRACE_MIN = 30;

export interface KcUserRecord {
  id: string;
  username: string;
  email?: string;
  createdTimestamp?: number;
  attributes?: Record<string, string[] | string | undefined>;
}

/** The part of the Keycloak admin API the lifecycle needs. */
export interface AdminApi {
  /** Delete by id; a user that is already gone is not an error. */
  deleteUser(id: string): Promise<void>;
  /** The users whose name matches `r3-` (a search: the caller filters further). */
  listTestUsers(): Promise<KcUserRecord[]>;
}

/**
 * Keycloak 24+ keeps only the attributes the realm's user profile declares (the "unmanaged
 * attributes" policy is off by default): a user created with `vezha_e2e_run` would silently lose
 * it. This returns the realm's user-profile configuration with the attribute declared (admin-only
 * view and edit, never shown to the user), and whether it had to be added.
 */
export function withRunAttribute(profile: {
  attributes?: { name: string }[];
  unmanagedAttributePolicy?: string;
  [key: string]: unknown;
}): { changed: boolean; profile: typeof profile } {
  const declared = (profile.attributes ?? []).some((a) => a.name === RUN_ATTRIBUTE);
  const unmanaged = profile.unmanagedAttributePolicy === 'ENABLED' || profile.unmanagedAttributePolicy === 'ADMIN_EDIT';
  if (declared || unmanaged) return { changed: false, profile };
  const attribute = {
    name: RUN_ATTRIBUTE,
    displayName: RUN_ATTRIBUTE,
    validations: {},
    annotations: {},
    permissions: { view: ['admin'], edit: ['admin'] },
    multivalued: false,
  };
  return { changed: true, profile: { ...profile, attributes: [...(profile.attributes ?? []), attribute] } };
}

/** The run id a user carries, if any. */
export function runIdOf(user: KcUserRecord): string | undefined {
  const raw = user.attributes?.[RUN_ATTRIBUTE];
  const value = Array.isArray(raw) ? raw[0] : raw;
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

/** A user that looks like the suite's: the name prefix and the e-mail domain. */
export function isSuiteUser(user: KcUserRecord): boolean {
  return (
    typeof user.username === 'string' &&
    user.username.startsWith(USER_PREFIX) &&
    typeof user.email === 'string' &&
    user.email.toLowerCase().endsWith(USER_EMAIL_DOMAIN)
  );
}

/**
 * The sweeper's grace period in ms: `VEZHA_E2E_SWEEP_GRACE_MIN` minutes, default 30. Never 0 (a
 * sweeper without a grace period deletes a concurrent run's users): zero, a negative number or
 * text is refused with a clear message rather than silently replaced.
 */
export function sweepGraceMs(env: Record<string, string | undefined> = process.env): number {
  const raw = env.VEZHA_E2E_SWEEP_GRACE_MIN;
  if (raw === undefined || raw.trim() === '') return DEFAULT_SWEEP_GRACE_MIN * 60_000;
  const minutes = Number(raw);
  if (!Number.isFinite(minutes) || minutes < 1) {
    throw new Error(
      `VEZHA_E2E_SWEEP_GRACE_MIN must be a number of minutes of at least 1 (got "${raw}"): the sweeper ` +
        `never runs without a grace period, the default is ${DEFAULT_SWEEP_GRACE_MIN}.`,
    );
  }
  return minutes * 60_000;
}

export interface SweepOptions {
  /** The id of the running run: its users are never swept. */
  runId: string;
  now: number;
  graceMs: number;
}

/**
 * Delete the suite's users left by earlier runs: they carry the run attribute of another run and
 * were created more than the grace period ago. A user without the attribute, without a known
 * creation time or younger than the grace period stays. A failed delete does not stop the others:
 * the errors are returned.
 */
export async function sweepStale(api: AdminApi, opts: SweepOptions): Promise<{ deleted: number; errors: string[] }> {
  if (!(opts.graceMs > 0)) throw new Error('sweepStale: the grace period must be positive');
  if (!opts.runId) throw new Error('sweepStale: no run id');
  let deleted = 0;
  const errors: string[] = [];
  for (const u of await api.listTestUsers()) {
    if (!isSuiteUser(u)) continue;
    const marker = runIdOf(u);
    if (!marker || marker === opts.runId) continue;
    if (typeof u.createdTimestamp !== 'number') continue;
    if (opts.now - u.createdTimestamp <= opts.graceMs) continue;
    try {
      await api.deleteUser(u.id);
      deleted++;
    } catch (e) {
      errors.push(`${u.id}: ${(e as Error).message}`);
    }
  }
  return { deleted, errors };
}

/**
 * What teardown does: delete the users the run recorded by id and every suite user that carries
 * THIS run's id (a user made but not yet recorded). It attempts all of them: a failed delete is
 * collected and, once every user was tried, the error names the ids that are still there.
 */
export async function cleanUpRun(
  api: AdminApi,
  opts: { runId: string | undefined; recordedIds: string[] },
): Promise<{ deleted: number }> {
  const ids = new Set(opts.recordedIds);
  const failures: string[] = [];
  if (opts.runId) {
    try {
      for (const u of await api.listTestUsers()) {
        if (isSuiteUser(u) && runIdOf(u) === opts.runId) ids.add(u.id);
      }
    } catch (e) {
      // the recorded ids can still be deleted; the error is reported at the end
      failures.push(`listing the run's users: ${(e as Error).message}`);
    }
  }
  let deleted = 0;
  const left: string[] = [];
  for (const id of ids) {
    try {
      await api.deleteUser(id);
      deleted++;
    } catch (e) {
      left.push(id);
      failures.push(`${id}: ${(e as Error).message}`);
    }
  }
  if (failures.length > 0) {
    throw new Error(
      `e2e teardown: ${left.length} of ${ids.size} test user(s) could not be deleted` +
        `${left.length > 0 ? ` (ids: ${left.join(', ')})` : ''}; deleted ${deleted}. ${failures.join('; ')}`,
    );
  }
  return { deleted };
}

function readLines(path: string): string[] {
  if (!existsSync(path)) return [];
  return readFileSync(path, 'utf8')
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);
}

/** The files the run keeps in its state directory (`fixtures/secrets.ts`). */
export const STATE_FILES = { secrets: 'secrets.txt', users: 'users.txt', started: 'started.json' } as const;

/**
 * Remove the run's files from the state directory. `secrets.txt` holds the plaintext passwords and
 * session cookies of the run, so it goes whenever this is called, unless `keepSecrets` is set (the
 * artifact scan of `npm run test:checked` still needs it and removes it itself with
 * `--cleanup`, whatever its outcome).
 */
export function removeRunState(dir: string, opts: { keepSecrets: boolean; keepIds: boolean }): void {
  if (!opts.keepSecrets) rmSync(join(dir, STATE_FILES.secrets), { force: true });
  if (!opts.keepIds) {
    rmSync(join(dir, STATE_FILES.users), { force: true });
    rmSync(join(dir, STATE_FILES.started), { force: true });
  }
  try {
    rmdirSync(dir); // only if it is empty now
  } catch {
    /* not empty, or gone */
  }
}

export interface TeardownOptions {
  stateDir: string;
  env: Record<string, string | undefined>;
}

/**
 * Global teardown, end to end: delete the run's users, then remove the secrets from disk EVEN when
 * the deletion failed (the error is rethrown afterwards, so the run is reported as failed and the
 * ids are in the message). `VEZHA_E2E_DEFER_SECRETS_CLEANUP=1` (set by `npm run test:checked`)
 * keeps `secrets.txt` for the artifact scan that runs next and removes it with `--cleanup`; a
 * plain `npm test` has no scan after it, so the teardown removes everything.
 */
export async function runTeardown(api: AdminApi, opts: TeardownOptions): Promise<{ deleted: number }> {
  const { stateDir: dir, env } = opts;
  const keepSecrets = env.VEZHA_E2E_DEFER_SECRETS_CLEANUP === '1';
  let runId: string | undefined;
  try {
    const startedPath = join(dir, STATE_FILES.started);
    if (existsSync(startedPath)) runId = (JSON.parse(readFileSync(startedPath, 'utf8')) as { runId?: string }).runId;
  } catch {
    /* an unreadable marker: only the recorded ids are deleted */
  }
  let failed = true;
  try {
    const result = await cleanUpRun(api, { runId, recordedIds: readLines(join(dir, STATE_FILES.users)) });
    failed = false;
    return result;
  } finally {
    // the ids of users that could not be deleted stay for the error report and the next sweep
    removeRunState(dir, { keepSecrets, keepIds: failed });
  }
}
