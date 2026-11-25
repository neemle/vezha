# Vezha E2E suite

Playwright-driven end-to-end tests against a running stack. The only spec today
(`tests/smoke.spec.ts`) drives the unauthenticated SPA shell on five device
viewports; the `mock-agent` fixture (`fixtures/mock-agent.ts`) is wired for
specs that need a populated cluster, but no spec uses it yet.

Verified end to end in Docker on 2026-11-25 (VEZHA-51); the measurements and the
CI decision are in `rust-backend/TESTING.md`, section "VEZHA-51 Playwright E2E CI
decision". Read "What the stack must look like" before bringing a stack up: the
suite fails against a stack that is merely "running".

## What the stack must look like

The suite needs more than "the SPA answers on a port":

1. **The browser must see the SPA as `localhost`.** The SPA uses
   `crypto.subtle` (PKCE) and that API does not exist on a plain `http://` origin
   other than `localhost`. On `http://some-host:8080` the login page dies with
   `Cannot read properties of undefined (reading 'digest')`. Use
   `http://localhost:<port>` (the default `VEZHA_E2E_BASE_URL` is
   `http://localhost:8080`). If Playwright runs in a container, give it the
   network namespace of the business-api container (`--network container:<api>`)
   or `--network host`; a Docker network name is not enough.
2. **Keycloak must be reachable from the browser at the OIDC issuer URL, and that
   URL must be `https://` or `http://localhost`.** The SPA validates the issuer it
   gets from `/api/auth/oidc-config` (`auth.service.ts`, `isPlausibleOidcConfig`)
   and rejects anything else ("OIDC config rejected by client-side validation").
   `/auth/login` then sends the browser straight to
   `<issuer>/protocol/openid-connect/auth?...`, so the issuer must also answer.
   Set `OIDC_ISSUER_URL` (and `OIDC_EXTERNAL_ISSUER_URL` when the backend reaches
   Keycloak by another name) to e.g. `http://localhost:8180/realms/vezha`.
   The realm comes from `docker/keycloak/vezha-realm.json` (`--import-realm`).
3. **business-api serves the SPA** (`WWWROOT_PATH`, the built `frontend/dist`) and
   runs with `INSECURE_DEV_COOKIES=1` on plain http. It needs Postgres; Redis and
   NATS are what `MODE=ingress` requires (the README of old named postgres /
   keycloak / business-api / ingress). The metrics database (TimescaleDB) is not
   needed by the smoke suite: business-api only warns without it.
   business-api (and ingress) EXIT at startup if Postgres is not accepting
   connections yet (`failed to connect to business database`): start them only
   after Postgres is up.
4. **No user and no agent is needed by the current spec.** The realm has no
   users, and the spec never logs in.

## Running locally

A stack that satisfies the section above, then:

1. Build the mock agent (only needed by specs that call `startMockAgent`):

   ```sh
   cd rust-backend && cargo build -p mock-agent --release
   export VEZHA_MOCK_AGENT_BIN=$PWD/target/release/mock-agent   # absolute path
   ```

   The default `rust-backend/target/release/mock-agent` is relative to the
   working directory, which is `tests/e2e` when Playwright runs: it does not
   exist there, so always set `VEZHA_MOCK_AGENT_BIN`. The agent connects to
   `VEZHA_E2E_GRPC_ENDPOINT` (default `http://localhost:5002`, the gRPC port
   embedded in business-api).

2. Install the dependencies (the lockfile is committed; `npm ci` fails without it):

   ```sh
   cd tests/e2e
   npm ci
   npx playwright install --with-deps chromium webkit
   ```

   Only Chromium and WebKit are used (Desktop Chrome and Pixel 5 are Chromium,
   iPad and iPhone are WebKit); `npx playwright install --with-deps` without
   names also downloads Firefox, which no project uses. The official image
   `mcr.microsoft.com/playwright:v<version>-noble` already holds the browsers and
   the system libraries: use the tag that matches `@playwright/test` in
   `package-lock.json` (1.65.1 at the time of writing) and skip `install`.

3. Run the suite:

   ```sh
   npm test                # all projects (5 device viewports)
   npm run test:phone      # iPhone 13 + Pixel 5 only
   npm run test:desktop    # 1920 + 1440 only
   npm run test:ui         # interactive UI mode
   CI=1 npm test           # CI settings: 2 workers, 1 retry, html report
   ```

   Without `CI` the run uses one worker per half of the cores and no retry.
   Expect 15 test slots: 12 run, 3 skip by design (the "phone only" test on the
   desktop and tablet projects).

## A throwaway stack with plain `docker run`

The repo's `docker-compose.yml` is NOT a verified way to a stack for this suite:
it needs a `.env` that the repo does not ship (no example), its services build
`Dockerfile.services` which `COPY`s a `.docker-certs/` directory that is
git-ignored (create it empty), its `e2e-tests` service points at a
`tests/e2e/Dockerfile` that does not exist, and it publishes business-api on
`5100` and Keycloak on `5180` while the suite defaults to `8080`; its
`OIDC_ISSUER_URL` default (`http://keycloak:8080/...`) fails the issuer check
above unless `OIDC_EXTERNAL_ISSUER_URL` is set to a `localhost` URL. None of it
was run.

What was run (one network, every container named `e2e-*`). The backend image was
`mkdir -p .docker-certs && docker build -f Dockerfile.services -t e2e-services:1 .`
(SPA included in `/app/wwwroot`: then leave out `WWWROOT_PATH` and the `docker cp`
below); the same stack also ran from a release binary built in a Rust toolchain
image with the SPA copied to `/srv/wwwroot`, as written below.

```sh
docker network create vezha-e2e-net
# Postgres: scripts/ci/start-postgres.sh (digest-pinned neemle/pg.lite, trust auth)
PG_NETWORK=vezha-e2e-net PG_CONTAINER=e2e-pg bash scripts/ci/start-postgres.sh
docker run -d --name e2e-redis --network vezha-e2e-net redis:7-alpine
docker run -d --name e2e-nats  --network vezha-e2e-net nats:2-alpine --jetstream --store_dir /data -m 8222
# business-api (the release binary + the built SPA in /srv/wwwroot); it owns the network
# namespace that Keycloak and Playwright join, so `localhost` is the same for all three
docker create --name e2e-api --network vezha-e2e-net \
  -e MODE=business-api -e PORT=8080 -e WWWROOT_PATH=/srv/wwwroot -e INSECURE_DEV_COOKIES=1 \
  -e 'ConnectionStrings__BusinessDb=Host=e2e-pg;Port=5432;Database=postgres;Username=postgres' \
  -e REDIS_CONNECTION=e2e-redis:6379 -e NATS_URL=nats://e2e-nats:4222 \
  -e OIDC_ISSUER_URL=http://localhost:8180/realms/vezha -e OIDC_CLIENT_ID=vezha-api \
  <image with vezha-backend>
docker cp frontend/dist/vezha/browser e2e-api:/srv/wwwroot && docker start e2e-api
# MODE=ingress is the same image and env with MODE=ingress (it speaks h2c only)
docker run -d --name e2e-keycloak --network container:e2e-api \
  -e KEYCLOAK_ADMIN=<admin> -e KEYCLOAK_ADMIN_PASSWORD=<test password> \
  -v "$PWD/docker/keycloak/vezha-realm.json:/opt/keycloak/data/import/vezha-realm.json:ro" \
  quay.io/keycloak/keycloak:26.1 start-dev --http-port=8180 --import-realm
docker run -d --name e2e-pw --network container:e2e-api --ipc=host \
  mcr.microsoft.com/playwright:v1.65.1-noble sleep infinity
docker cp tests/e2e e2e-pw:/work
docker exec -w /work e2e-pw sh -c 'npm ci && CI=1 npx playwright test'
```

Ready means: `http://localhost:8080/auth/login` answers 200 and
`http://localhost:8180/realms/vezha/.well-known/openid-configuration` answers 200.
Remove everything afterwards (`docker stop` + `docker rm` every `e2e-*`
container, `docker network rm vezha-e2e-net`).

## Device matrix

| Project | Viewport | Notes |
|---|---|---|
| `desktop-1920` | 1920×1080 | Operator desktop default (Chromium) |
| `laptop-1440`  | 1440×900  | Common laptop (Chromium) |
| `tablet-ipad`  | iPad gen 7 landscape | Tablet collapse threshold (WebKit) |
| `phone-iphone13` | iPhone 13 | Modern iOS (WebKit) |
| `phone-pixel5` | Pixel 5 | Modern Android (Chromium) |

Tests gate themselves to the relevant subset via
`test.skip(testInfo.project.name ...)`.

## Writing a spec: the unauthenticated entry point

An unauthenticated visit to any route ends on the SPA's own `/auth/login` or
`/auth/callback` only for a moment: with a reachable Keycloak the SPA immediately
navigates to the Keycloak authorize URL. A bare `toHaveURL(/\/auth\/login/)` is
therefore a race (and always red on Chromium once Keycloak answers). Accept both,
as `smoke.spec.ts` does (`IDP_OR_LOGIN`).

## Adding a test that needs a populated cluster

```ts
import { startMockAgent, MockAgentHandle } from '../fixtures/mock-agent';

test.describe('cluster detail with one server', () => {
  let agent: MockAgentHandle;

  test.beforeAll(async () => {
    // Replace OTP + cluster_id with values your seeding helper
    // produced via the admin-side API. The mock-agent then
    // enrols, streams telemetry, and the SPA's polling sees it.
    agent = await startMockAgent({
      otp: process.env.VEZHA_E2E_JOIN_OTP!,
      clusterId: process.env.VEZHA_E2E_CLUSTER_ID!,
      pattern: 'sin',
    });
  });

  test.afterAll(async () => agent.stop());

  test('the server card shows the synthetic CPU value', async ({ page }) => {
    await page.goto('/clusters/' + process.env.VEZHA_E2E_CLUSTER_ID);
    await expect(page.getByText(/CPU/i)).toBeVisible();
  });
});
```

Such a spec also needs a user in the realm (it has none) and a way to create the
cluster and its OTP through the API; neither exists yet (the placeholder variables
above are not produced by anything).

## CI

Not wired into any workflow. The measurements, the decision, the cost estimate and
a draft workflow are in `rust-backend/TESTING.md`, section "VEZHA-51 Playwright E2E
CI decision".
