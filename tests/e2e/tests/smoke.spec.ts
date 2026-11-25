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
    // The shell renders the brand somewhere on every page.
    await expect(page.locator('body')).toBeVisible();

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
  // Skip these on desktop projects — they're checks specifically
  // for narrow viewports where the layout collapses to a drawer /
  // hamburger.
  test.beforeEach(async ({}, testInfo) => {
    test.skip(
      !testInfo.project.name.startsWith('phone-'),
      'phone-only test',
    );
  });

  test('login page fits without horizontal scroll', async ({ page }) => {
    await page.goto('/auth/login');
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
