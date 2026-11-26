import { defineConfig, devices } from '@playwright/test';

/**
 * Playwright config for the Vezha SPA. Drives an already running stack
 * (nothing in this directory starts one: see README.md for what it must
 * look like; `fixtures/docker-stack.ts` does not exist).
 *
 * Device matrix below targets:
 *   * desktop-1920  — primary "operator" workstation
 *   * laptop-1440   — common laptop screen
 *   * tablet-ipad   — landscape iPad
 *   * phone-iphone13 — modern iPhone
 *   * phone-pixel5  — modern Android
 *
 * Most specs run against all five projects; mobile-only and
 * desktop-only specs gate via `test.skip(testInfo.project.name ...)`.
 */

const BASE_URL = process.env.VEZHA_E2E_BASE_URL || 'http://localhost:8080';

export default defineConfig({
  testDir: './tests',
  // user lifecycle (VEZHA-26 R3 QA-fix): fail fast without the Keycloak admin pair, sweep leftovers
  // of crashed runs, and delete this run's test users even when tests fail
  globalSetup: './global-setup.ts',
  globalTeardown: './global-teardown.ts',
  timeout: 60_000,
  expect: { timeout: 10_000 },
  // CI-friendly defaults: fail fast, retry once.
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  workers: process.env.CI ? 2 : undefined,
  // The HTML report is always written (also locally): `playwright-report/` then exists after every
  // run, which is what lets scripts/scan-artifacts.sh treat "scanned zero files" as a failure.
  reporter: [['list'], ['html', { open: 'never' }]],
  use: {
    baseURL: BASE_URL,
    // Artifacts are SENSITIVE (README "Artifacts are sensitive"): the sign-in runs in a browser
    // Playwright does not instrument, so no trace holds a password; a retained trace of a spec
    // can still hold session cookies and join OTPs in its request log, which is why
    // scripts/scan-artifacts.sh runs after every run and CI uploads nothing it flags.
    // Kept only for a failing test (never for a passing one, retry or not).
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    video: 'retain-on-failure',
    // Cookies-only auth: must accept Set-Cookie from same-origin
    // backend.
    ignoreHTTPSErrors: true,
  },
  projects: [
    {
      name: 'desktop-1920',
      use: {
        ...devices['Desktop Chrome'],
        viewport: { width: 1920, height: 1080 },
      },
    },
    {
      name: 'laptop-1440',
      use: {
        ...devices['Desktop Chrome'],
        viewport: { width: 1440, height: 900 },
      },
    },
    {
      name: 'tablet-ipad',
      use: { ...devices['iPad (gen 7) landscape'] },
    },
    {
      name: 'phone-iphone13',
      use: { ...devices['iPhone 13'] },
    },
    {
      name: 'phone-pixel5',
      use: { ...devices['Pixel 5'] },
    },
  ],
});
