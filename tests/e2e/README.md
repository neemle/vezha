# Vezha E2E suite

Playwright-driven end-to-end tests against a running stack populated by
the `mock-agent` Rust binary.

## Running locally

1. Bring up the full stack (postgres / keycloak / business-api / ingress)
   via the existing dev compose. The SPA must be reachable on
   `http://localhost:8080` (or set `VEZHA_E2E_BASE_URL`).
2. Build the mock agent:

   ```sh
   cd rust-backend && cargo build -p mock-agent --release
   ```

3. Install Playwright deps:

   ```sh
   cd tests/e2e
   npm ci
   npx playwright install --with-deps
   ```

4. Run the suite:

   ```sh
   npm test                # all projects (5 device viewports)
   npm run test:phone      # iPhone 13 + Pixel 5 only
   npm run test:desktop    # 1920 + 1440 only
   npm run test:ui         # interactive UI mode
   ```

## Device matrix

| Project | Viewport | Notes |
|---|---|---|
| `desktop-1920` | 1920×1080 | Operator desktop default |
| `laptop-1440`  | 1440×900  | Common laptop |
| `tablet-ipad`  | iPad gen 7 landscape | Tablet collapse threshold |
| `phone-iphone13` | iPhone 13 | Modern iOS |
| `phone-pixel5` | Pixel 5 | Modern Android |

Tests gate themselves to the relevant subset via
`test.skip(testInfo.project.name ...)`.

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

## CI

Wiring into `.github/workflows/ci.yml` is intentionally deferred until
the suite has a stable foundation. The shape will be:

```yaml
e2e:
  runs-on: ubuntu-latest
  needs: [backend-tests, frontend-tests]
  steps:
    - checkout
    - cargo build -p mock-agent --release
    - docker compose up -d  # full stack
    - <seed cluster + OTP via admin API>
    - cd tests/e2e && npm ci && npx playwright install --with-deps
    - npm test
    - upload-artifact: playwright-report/
```
