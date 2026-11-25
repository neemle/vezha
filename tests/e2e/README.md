# Vezha E2E suite

Playwright-driven end-to-end tests against a running stack. Two specs:
`tests/smoke.spec.ts` drives the unauthenticated SPA shell on five device
viewports; `tests/windows-viewer.spec.ts` (VEZHA-26 R3) signs in, seeds a cluster
and drives the Windows remote-desktop viewer against a SIMULATED Windows agent
(`mock-agent --rdp-sim`): see "The Windows viewer spec" below. The `mock-agent`
fixture (`fixtures/mock-agent.ts`) and the sign-in/seeding helpers
(`fixtures/stack.ts`) are what a spec that needs a populated cluster uses.

Verified in Docker on 2026-11-25 (VEZHA-51; the corrected steps with backend option B,
option A last run under the earlier procedure); the measurements and the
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
4. **No user and no agent is needed by `smoke.spec.ts`.** The realm has no
   users, and that spec never logs in. `windows-viewer.spec.ts` needs more, and
   creates it at run time (it never edits the realm file): Keycloak's bootstrap
   admin (`VEZHA_E2E_KC_ADMIN` / `VEZHA_E2E_KC_ADMIN_PASSWORD`, default the
   throwaway `e2e` / `e2e-test-only` of step 0) reachable from the test runner at
   `VEZHA_E2E_KC_URL` (default `http://localhost:8180`), a **second backend
   process in `MODE=enrollment`** (the agent's join RPC; business-api's embedded
   gRPC on 5002 serves the agent stream only), the mock-agent binary, and
   Postgres (the licence gate).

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


Everything below ran in Docker: one network, every container named `e2e-*`, every
long-running container started with `--rm` and, where its image declares a volume
(`redis:7-alpine` declares `/data`), with `--tmpfs` on that path, so nothing
anonymous is left behind. Run it in bash from the repository root. On Windows Git
Bash export `MSYS_NO_PATHCONV=1` (otherwise `/src` and `/target` are rewritten to
`C:/Program Files/Git/...`) and set `SRC="$(pwd -W)"` in step 0 instead of `$PWD`.

**0. Variables**

```sh
export MSYS_NO_PATHCONV=1                      # Git Bash on Windows only; harmless elsewhere
SRC="$PWD"                                     # Git Bash on Windows: SRC="$(pwd -W)"
KC_USER=e2e; KC_PASS=e2e-test-only             # throwaway test values, used by Keycloak AND business-api
```

**1. The backend: build the image or the binary (A or B)**

business-api needs the release `vezha-backend`, and the SPA it serves
(`WWWROOT_PATH`). After this step `API_IMAGE_ARGS` holds what `docker create` of
step 4 needs, and `NEED_SPA_COPY` says whether step 4 must copy the SPA in.

A. The image that CI builds (SPA and musl backend inside, user `vezha`, entrypoint
`/app/vezha-backend`, `WWWROOT_PATH=/app/wwwroot`). Nothing to copy later. Takes 4 to
14 minutes depending on the layer cache, and pulls `rust:1.100-alpine` and `node:24-alpine`.
**Option A was last run under the earlier procedure (10 green suite runs); it was NOT
re-verified after the README fixes (the corrected steps were followed with option B).**

```sh
mkdir -p .docker-certs                         # Dockerfile.services COPYs it; git-ignored, may stay empty
docker build -f Dockerfile.services -t e2e-services:1 .
API_IMAGE_ARGS=(e2e-services:1); NEED_SPA_COPY=0
```

B. A release binary built in a Rust toolchain container, the SPA built in `node:24`
(about 2 minutes of cargo on 24 cores with a warm crate cache, much longer on a
small machine). `RUST_IMAGE` is any glibc image with cargo 1.100 (`rust:1.100`); the
binary is built and run in that same image. `TARGET` is a directory (or an existing
Docker volume) that receives the build output; `rust-backend/target` is git-ignored.
Add `-v <crate-cache-volume>:/usr/local/cargo/registry` to the first command to reuse
downloaded crates.

```sh
RUST_IMAGE=rust:1.100
TARGET="$SRC/rust-backend/target"
docker run --rm -v "$SRC:/src:ro" -v "$TARGET:/target" -e CARGO_TARGET_DIR=/target/e2e \
  -w /src/rust-backend "$RUST_IMAGE" cargo build --locked --release -p vezha-backend -p mock-agent
# the SPA: built from a copy on a tmpfs (nothing is written into the repository) and
# written as a tar stream, which step 4 unpacks into the API container
SPA_TAR="${TMPDIR:-/tmp}/e2e-spa.tar"
docker run --rm --tmpfs /work:exec,size=3g -v "$SRC/frontend:/src:ro" -w /work node:24 sh -c \
  'cp -r /src/. . && npm ci --no-audit --no-fund >&2 && npm run build >&2 && tar -C dist/vezha/browser -cf - .' > "$SPA_TAR"
API_IMAGE_ARGS=(-e WWWROOT_PATH=/srv -v "$TARGET:/target:ro" --entrypoint /target/e2e/release/vezha-backend "$RUST_IMAGE")
NEED_SPA_COPY=1
```

**2. Network, Postgres, Redis, NATS**

```sh
docker network create vezha-e2e-net
# Postgres: scripts/ci/start-postgres.sh (digest-pinned neemle/pg.lite, trust auth, --rm)
PG_NETWORK=vezha-e2e-net PG_CONTAINER=e2e-pg bash scripts/ci/start-postgres.sh
docker run -d --rm --tmpfs /data --name e2e-redis --network vezha-e2e-net redis:7-alpine
docker run -d --rm --tmpfs /data --name e2e-nats  --network vezha-e2e-net nats:2-alpine --jetstream --store_dir /data -m 8222
```

**3. Wait for Postgres (a step of its own, not optional)**

business-api and ingress EXIT at startup (`failed to connect to business database:
Connection refused`) if Postgres is not accepting connections, and a script that runs
the next step right away loses that race. On the user-defined network there is no
published-port proxy, so an open port means Postgres is listening. `scripts/ci/wait-for-tcp.sh`
cannot be used here: `PG_NETWORK` publishes no port on the host.

```sh
docker run --rm --network vezha-e2e-net alpine:3 timeout 60 sh -c 'until nc -z e2e-pg 5432; do sleep 0.5; done' \
  || { echo "Postgres not accepting connections after 60 s: docker logs e2e-pg" >&2; exit 1; }
```

The `|| { ...; exit 1; }` is the point: `timeout` exits 124 when Postgres never comes up, and
without it the script would go on and start business-api against a database that is not there.

**4. business-api (it owns the network namespace that Keycloak and Playwright join,
so `localhost` is the same for all three)**

business-api refuses to start unless `KEYCLOAK_SERVICE_CLIENT_ID` or `KEYCLOAK_ADMIN`
is set (`missing KEYCLOAK_SERVICE_CLIENT_ID or KEYCLOAK_ADMIN`, `main.rs`, no default;
the image sets neither). This stack uses the admin pair, `KEYCLOAK_ADMIN` and
`KEYCLOAK_ADMIN_PASSWORD`, with the same values as the Keycloak bootstrap admin of step 5
(with `KEYCLOAK_SERVICE_CLIENT_ID` instead, `KEYCLOAK_SERVICE_CLIENT_SECRET` is the
secret of that client; the smoke suite never calls the admin API, so the values are not
checked). Without it the container exits, and the next `--network container:e2e-api`
fails with `cannot join network namespace of a non running container`.

```sh
docker create --name e2e-api --network vezha-e2e-net \
  -e MODE=business-api -e PORT=8080 -e INSECURE_DEV_COOKIES=1 \
  -e 'ConnectionStrings__BusinessDb=Host=e2e-pg;Port=5432;Database=postgres;Username=postgres' \
  -e REDIS_CONNECTION=e2e-redis:6379 -e NATS_URL=nats://e2e-nats:4222 \
  -e OIDC_ISSUER_URL=http://localhost:8180/realms/vezha -e OIDC_CLIENT_ID=vezha-api \
  -e KEYCLOAK_ADMIN="$KC_USER" -e KEYCLOAK_ADMIN_PASSWORD="$KC_PASS" \
  "${API_IMAGE_ARGS[@]}"
if [ "$NEED_SPA_COPY" = 1 ]; then docker cp - e2e-api:/srv < "$SPA_TAR"; fi   # option B only
docker start e2e-api
# MODE=ingress is the same image and env with MODE=ingress (it speaks h2c only)
```

**5. Keycloak and Playwright, in the API's network namespace**

```sh
docker run -d --rm --name e2e-keycloak --network container:e2e-api \
  -e KC_BOOTSTRAP_ADMIN_USERNAME="$KC_USER" -e KC_BOOTSTRAP_ADMIN_PASSWORD="$KC_PASS" \
  -v "$SRC/docker/keycloak/vezha-realm.json:/opt/keycloak/data/import/vezha-realm.json:ro" \
  quay.io/keycloak/keycloak:26.1 start-dev --http-port=8180 --import-realm
docker run -d --rm --name e2e-pw --network container:e2e-api --ipc=host \
  mcr.microsoft.com/playwright:v1.65.1-noble sleep infinity
docker cp tests/e2e e2e-pw:/work
```

**5b. For `windows-viewer.spec.ts` only: enrollment, and the mock agent in the Playwright container**

The mock agent joins through `MODE=enrollment` (port 5001 here) and then streams to the gRPC server
embedded in business-api (5002). Both processes share the API's network namespace, so the runner
reaches them as `localhost`. The Playwright container also needs the mock-agent binary (option B
leaves it in `$TARGET/e2e/release/mock-agent`; the image's glibc is newer than the Rust image's, so
it runs). Mount the target directory read-only when you start `e2e-pw` in step 5 (add
`-v "$TARGET:/target:ro" -e VEZHA_MOCK_AGENT_BIN=/target/e2e/release/mock-agent`), and start:

```sh
docker run -d --rm --name e2e-enroll --network container:e2e-api \
  -e MODE=enrollment -e PORT=5001 \
  -e 'ConnectionStrings__BusinessDb=Host=e2e-pg;Port=5432;Database=postgres;Username=postgres' \
  -e REDIS_CONNECTION=e2e-redis:6379 -e NATS_URL=nats://e2e-nats:4222 \
  "${API_IMAGE_ARGS[@]}"      # option B: -v "$TARGET:/target:ro" --entrypoint /target/e2e/release/vezha-backend
```

(use the same image arguments as step 4; `-e WWWROOT_PATH` is not needed). Run the spec with
`VEZHA_E2E_GRPC_ENDPOINT=http://localhost:5001 VEZHA_E2E_GRPC_STREAM_ENDPOINT=http://localhost:5002`.
Step 8 must also stop `e2e-enroll`.

**6. Wait until the stack is ready**

Ready means: `http://localhost:8080/auth/login` answers 200 and
`http://localhost:8180/realms/vezha/.well-known/openid-configuration` answers 200
(Keycloak takes about 30 s). The probe runs from a throwaway container in the same
namespace, with `127.0.0.1` because busybox `wget` resolves `localhost` to `::1` first
and the server listens on IPv4 only (the services image has no `curl`):

```sh
docker run --rm --network container:e2e-api alpine:3 timeout 180 sh -c \
  'until wget -q -O /dev/null http://127.0.0.1:8080/auth/login && wget -q -O /dev/null http://127.0.0.1:8180/realms/vezha/.well-known/openid-configuration; do sleep 1; done' 2>/dev/null \
  || { echo "stack not ready after 180 s: docker logs e2e-api e2e-keycloak" >&2; exit 1; }
echo "ready"
```

On timeout this prints the hint and exits 1 (`timeout` itself exits 124), so a script
never runs the suite against a stack that is not up.

**7. Run the suite**

```sh
docker exec -w /work e2e-pw sh -c 'npm ci && npm test'            # README mode: 12 passed, 3 skipped
docker exec -w /work -e CI=1 e2e-pw npx playwright test           # CI mode: 12 passed, 3 skipped, 0 retries
```

**8. Remove everything**

The `--rm` containers disappear when stopped; the API was created without `--rm` so that
its logs survive a crash (`docker logs e2e-api`).

```sh
docker stop e2e-pw e2e-keycloak e2e-api e2e-nats e2e-redis e2e-pg      # plus e2e-enroll when step 5b ran
docker rm e2e-api
docker network rm vezha-e2e-net
docker ps -a --filter name=e2e-; docker volume ls    # nothing named e2e-, no anonymous volumes
```

Then delete `$SPA_TAR`, the image you built (`docker rmi e2e-services:1`) or
`rust-backend/target` (option B), and, if the machine is short of disk, the images
pulled for this (`docker rmi mcr.microsoft.com/playwright:v1.65.1-noble
quay.io/keycloak/keycloak:26.1 nats:2-alpine redis:7-alpine`).


## The Windows viewer spec (VEZHA-26 R3)

`tests/windows-viewer.spec.ts` runs the real SPA, backend and Keycloak against `mock-agent --rdp-sim`,
a simulated Windows agent that serves the RDP bridge's in-band protocol over the VNC tunnel
(`rust-backend/crates/mock-agent/src/rdp_inband.rs` is the protocol and the scenario table,
`rdp_sim.rs` the driver). It proves the viewer (login form, frames, resize, input, audio, microphone,
error surfaces, reconnect), the relay and the byte protocol. It does NOT prove RDP, NLA against a real
host, audio devices, or the registry flip: those stay in the owner's runbook (VEZHA-26 R0-R11).

```sh
docker exec -w /work -e VEZHA_E2E_GRPC_ENDPOINT=http://localhost:5001 \
  -e VEZHA_E2E_GRPC_STREAM_ENDPOINT=http://localhost:5002 e2e-pw \
  npx playwright test tests/windows-viewer.spec.ts --project=desktop-1920
```

* **Projects:** Chromium only (the microphone test uses Chromium's fake media device); the two WebKit
  projects skip. 18 tests run per project, 1 is skipped by design (see the legacy agent below).
* **Authentication, with no realm edit and no database write** (`fixtures/stack.ts`): a user is created
  in Keycloak through its admin REST API with the realm role `platform-admin` (the licence is issued
  through a platform-admin route), unique per run (`r3-<project>-<hex>`, never deleted: the Keycloak of
  the throwaway stack goes with the stack); the browser signs in through the real Keycloak form; the
  cluster, a join OTP per agent and the licence go through the product's API with the session
  cookies and the `X-CSRF-Token` header. Remote control needs a licence (the Free level has none).
* **The simulator** logs what the viewer sent to a JSON-lines file (`--rdp-log`; the password only as
  SHA-256 and length) and takes commands on its standard input (`end`, `error <text>`, `audio <ms>`,
  `mic-open`, `mic-close`, `frame <w> <h>`, `raw <hex>`...): `MockAgentHandle.readLog()` and `.send()`.
  The login picks the outcome (`baduser` or the password `wrong-password`: login failed; `nlafail`;
  `hostoff`; `timeout`; `slowhost`: 2.5 s; `dropper`: a drop after connect). Frames are grayscale JPEGs
  whose scene (background) and sequence number the spec reads back from the canvas pixels.
* **An agent from before the bridge** (`--rdp-legacy`: raw 0xFF JPEG frames, `rdp_login` ignored): the
  spec pins what the viewer does TODAY (blank page for ever, VEZHA-26 G4). When the viewer hardening
  (R4v) is in, run with `VEZHA_E2E_EXPECT_LEGACY_TIMEOUT=1`: that test then expects a visible error, and
  the "current behaviour" test is skipped.
* The microphone test and the audio test read what the page did (an `AudioContext` spy and the log),
  not what a human hears.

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
as `smoke.spec.ts` does (`IDP_OR_LOGIN`). A URL match proves nothing about what rendered
(the API serves `/auth/login` for any `index.html`, even a blank one), so also wait for
something only the real page has: the Keycloak sign-in form (`input[name="username"]`).
To inspect the SPA's own login route (the spinner "Redirecting to login...") hold the page
still, because the SPA leaves for Keycloak right after it renders and a bare
`page.evaluate` races that navigation: `smoke.spec.ts` answers the authorize request with
`route.fulfill({ status: 204 })`.

`IDP_OR_LOGIN` is still loose: it accepts any URL containing `/protocol/openid-connect/auth`.
It could be tightened to the `vezha` realm and the `code_challenge` (PKCE) parameter.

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
