import { ensureStateDir, writeRunStart } from './fixtures/secrets';
import { kcAdminCredentials, sweepStaleUsers } from './fixtures/stack';

/**
 * Before any spec: fail fast with a clear message when the Keycloak admin pair is not in the
 * environment (there is no default in source), start a fresh secrets directory outside every
 * artifact directory, and delete `r3-*` users that an earlier run left behind (it crashed before
 * its teardown, or Keycloak outlived it).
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
  // a new run starts from nothing: the previous run's secrets and user ids are not this run's
  const { rmSync } = await import('node:fs');
  const { join } = await import('node:path');
  for (const f of ['secrets.txt', 'users.txt', 'started.json']) rmSync(join(dir, f), { force: true });
  const startedAt = Date.now();
  writeRunStart(startedAt);
  const swept = await sweepStaleUsers(startedAt);
  if (swept > 0) console.log(`e2e setup: deleted ${swept} leftover r3-* user(s) of earlier runs`);
}
