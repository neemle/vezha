import { runTeardown } from './fixtures/lifecycle';
import { stateDir } from './fixtures/secrets';
import { adminApi } from './fixtures/stack';

/**
 * After the run, pass or fail: delete every Keycloak user the run created (by id, from the list
 * the fixtures recorded the moment each user was made; plus every suite user that carries this
 * run's `vezha_e2e_run` attribute, in case the recording itself was cut short), attempting all of
 * them and failing at the end with the ids that are still there, and then remove the run's
 * secrets from disk (`<tmpdir>/vezha-e2e-state/secrets.txt` holds plaintext passwords and session
 * cookies) even when the deletion failed. Playwright runs this even when tests fail; a plain
 * `npm test` is cleaned up here, `npm run test:checked` defers only `secrets.txt` to its artifact
 * scan (`VEZHA_E2E_DEFER_SECRETS_CLEANUP=1`, removed by `scan-artifacts --cleanup`). The logic is
 * `fixtures/lifecycle.ts` (`runTeardown`), which `scripts/guards.test.mjs` runs against a fake
 * admin API. `scripts/count-test-users.mjs` (`npm run check:users`) is the independent check
 * that nothing is left.
 */
export default async function globalTeardown(): Promise<void> {
  if (process.env.VEZHA_E2E_SKIP_USER_SETUP === '1') return;
  const { deleted } = await runTeardown(adminApi, { stateDir: stateDir(), env: process.env });
  console.log(`e2e teardown: deleted ${deleted} test user(s)`);
}
