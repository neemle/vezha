import { cleanUpRun } from './fixtures/stack';

/**
 * After the run, pass or fail: delete every Keycloak user the run created (by id, from the list
 * the fixtures recorded the moment each user was made; plus any `r3-*` user newer than the start
 * of the run, in case the recording itself was cut short). Playwright runs this even when tests
 * fail. `scripts/count-test-users.mjs` (`npm run check:users`) is the independent check that
 * nothing is left.
 */
export default async function globalTeardown(): Promise<void> {
  if (process.env.VEZHA_E2E_SKIP_USER_SETUP === '1') return;
  const { deleted } = await cleanUpRun();
  console.log(`e2e teardown: deleted ${deleted} test user(s)`);
}
