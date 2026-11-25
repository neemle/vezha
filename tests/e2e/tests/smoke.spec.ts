import { test, expect } from '@playwright/test';

/**
 * Baseline smoke tests — exercise the SPA shell on every device in
 * the matrix to catch layout regressions and gross JS errors early.
 *
 * These tests do NOT require a logged-in session; they hit only the
 * unauthenticated landing surface. Tests that drive cluster /
 * server / terminal flows live in their own files and depend on the
 * mock-agent fixture seeding state first.
 */

// With a reachable Keycloak, the SPA's /auth/login route immediately sends the browser to the
// identity provider (window.location.href = <issuer>/protocol/openid-connect/auth?...), so an
// unauthenticated visit ends either on the SPA's own /auth/(login|callback) route (a transient
// state, a race) or on the Keycloak authorize endpoint. Both are correct; VEZHA-51.
const IDP_OR_LOGIN = /\/auth\/(login|callback)|\/protocol\/openid-connect\/auth/;

test.describe('SPA shell', () => {
  test('login page renders and has no JS console errors', async ({
    page,
  }, testInfo) => {
    const consoleErrors: string[] = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        consoleErrors.push(msg.text());
      }
    });
    page.on('pageerror', (err) => {
      consoleErrors.push(err.message);
    });

    await page.goto('/auth/login');
    await expect(page).toHaveURL(IDP_OR_LOGIN);
    // The login surface must REALLY have rendered. `<body>` is visible on a blank page, and the
    // API's SPA fallback serves /auth/login for any index.html (even an empty one), so neither the
    // URL nor `body` proves anything (QA mutation, VEZHA-51: a blank index.html passed). A working
    // SPA (the Angular app booted, its /auth/login route ran and sent the browser to the identity
    // provider) ends on Keycloak's sign-in form: the username field and the Sign In button. The
    // suite requires a reachable Keycloak (README, "What the stack must look like"), so waiting for
    // the form is correct, and a missing or blank SPA never gets there.
    await expect(
      page.locator('input[name="username"]'),
      'Keycloak sign-in form (the SPA booted and redirected to the IdP)',
    ).toBeVisible();
    await expect(page.locator('#kc-login')).toBeVisible();

    // No JS errors on initial render. Filter known noisy
    // third-party messages so the assertion stays meaningful.
    const significant = consoleErrors.filter(
      (e) =>
        !e.includes('favicon') &&
        !e.includes('Manifest') &&
        !e.toLowerCase().includes('extension'),
    );
    expect.soft(significant, 'login page console errors').toEqual([]);

    testInfo.attach('console-errors', {
      body: significant.join('\n'),
      contentType: 'text/plain',
    });
  });

  test('unauthenticated nav redirects /clusters → /auth/login', async ({
    page,
  }) => {
    await page.goto('/clusters');
    await expect(page).toHaveURL(IDP_OR_LOGIN);
  });
});

test.describe('mobile layout', () => {
  // Phone viewports ONLY: `phone-iphone13` and `phone-pixel5` (the `phone-` prefix of the
  // project names in playwright.config.ts). It is skipped on `desktop-1920`, `laptop-1440`
  // AND `tablet-ipad`: the iPad (landscape) is not a phone, so the one layout check below
  // is deliberately not run on a tablet viewport. That is 3 skipped slots of 15 in every
  // run (12 run), not a flake and not a failure.
  test.beforeEach(async ({}, testInfo) => {
    test.skip(
      !testInfo.project.name.startsWith('phone-'),
      'phone-only test (skipped on desktop-1920, laptop-1440 and tablet-ipad)',
    );
  });

  test('login page fits without horizontal scroll', async ({ page }) => {
    // The SPA's /auth/login route sends the browser to Keycloak right after it renders, so a
    // bare `page.evaluate` races that navigation ("Execution context was destroyed": 2 of about
    // 10 README-mode runs failed on phone-pixel5 in the VEZHA-51 QA-fix re-run, and the QA
    // flagged the same race). Make the page hold still instead: answer the authorize request
    // with `204 No Content`, which a browser treats as "stay on this page", and wait for the
    // SPA's own spinner. What is measured is then the SPA's login route, deterministically,
    // on Chromium and WebKit alike, and without needing Keycloak for this test.
    await page.route(/\/protocol\/openid-connect\/auth/, (route) =>
      route.fulfill({ status: 204 }),
    );
    await page.goto('/auth/login');
    // (the spinner's text node is attached but Playwright does not count its box as visible)
    await expect(
      page.locator('app-login'),
      'the SPA login route rendered its spinner',
    ).toContainText('Redirecting to login...');
    // Assert the document doesn't overflow horizontally — the
    // common phone layout regression.
    const overflow = await page.evaluate(() => {
      return (
        document.documentElement.scrollWidth -
        document.documentElement.clientWidth
      );
    });
    expect(overflow).toBeLessThanOrEqual(1);
  });
});
