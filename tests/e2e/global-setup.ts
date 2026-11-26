import { randomBytes } from 'node:crypto';
import { rmSync } from 'node:fs';
import { join } from 'node:path';
import { removeRunState } from './fixtures/lifecycle';
import { ensureStateDir, writeRunStart } from './fixtures/secrets';
import { ensureRunAttribute, kcAdminCredentials, sweepStaleUsers } from './fixtures/stack';

/**
 * Before any spec: fail fast with a clear message when the Keycloak admin pair is not in the
 * environment (there is no default in source), start a fresh secrets directory outside every
 * artifact directory, give the run an id (the `vezha_e2e_run` attribute of every user it creates),
 * make sure the realm keeps that attribute, and delete the suite's users that an earlier run left
 * behind (it crashed before its teardown, or Keycloak outlived it): only users that carry the
 * attribute of ANOTHER run and are older than the grace period (`VEZHA_E2E_SWEEP_GRACE_MIN`,
 * default 30 minutes, never 0), so a concurrent run on a shared Keycloak is left alone.
 *
 * The specs that need no user (`smoke.spec.ts`) do not need Keycloak's admin API, but the suite
 * is one run: the check is the same for all, so a half-configured environment fails at the
 * start rather than in the middle. `VEZHA_E2E_SKIP_USER_SETUP=1` turns the whole user lifecycle
 * off for a run of the smoke spec alone (no admin pair needed).
 */
export default async function globalSetup(): Promise<void> {
  if (process.env.VEZHA_E2E_SKIP_USER_SETUP === '1') return;
  kcAdminCredentials();
  const dir = ensureStateDir();
  try {
    // a new run starts from nothing: the previous run's secrets and user ids are not this run's
    for (const f of ['secrets.txt', 'users.txt', 'started.json']) rmSync(join(dir, f), { force: true });
    const startedAt = Date.now();
    const runId = randomBytes(8).toString('hex');
    writeRunStart(startedAt, runId);
    await ensureRunAttribute();
    const { deleted, errors } = await sweepStaleUsers(runId, startedAt);
    if (deleted > 0) console.log(`e2e setup: deleted ${deleted} leftover test user(s) of earlier runs`);
    for (const e of errors) console.warn(`e2e setup: could not delete a leftover user: ${e}`);
  } catch (e) {
    // no teardown follows a failed setup: do not leave the secrets of this start on disk
    removeRunState(dir, { keepSecrets: false, keepIds: false });
    throw e;
  }
}
