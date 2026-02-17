import { test as base, type Page, type APIRequestContext } from '@playwright/test';

const API_BASE = process.env.API_BASE_URL ?? 'http://localhost:5000';

export interface TestUser {
  email: string;
  password: string;
  name: string;
  accessToken: string;
  refreshToken: string;
}

export interface AuthFixtures {
  authenticatedPage: Page;
  adminPage: Page;
  testUser: TestUser;
  adminUser: TestUser;
  apiContext: APIRequestContext;
}

let cachedTestUser: TestUser | null = null;
let cachedAdminUser: TestUser | null = null;

async function registerUser(
  request: APIRequestContext,
  email: string,
  password: string,
  name: string,
): Promise<TestUser> {
  const response = await request.post(`${API_BASE}/api/auth/register`, {
    data: { email, password, name },
  });

  if (response.ok()) {
    const body = await response.json();
    return {
      email,
      password,
      name,
      accessToken: body.accessToken,
      refreshToken: body.refreshToken,
    };
  }

  // Registration failed -- user may already exist, try login instead
  const loginResponse = await request.post(`${API_BASE}/api/auth/login`, {
    data: { email, password },
  });

  if (!loginResponse.ok()) {
    throw new Error(
      `Failed to register or login user ${email}: ${loginResponse.status()} ${await loginResponse.text()}`,
    );
  }

  const loginBody = await loginResponse.json();
  return {
    email,
    password,
    name,
    accessToken: loginBody.accessToken,
    refreshToken: loginBody.refreshToken,
  };
}

async function loginUser(
  request: APIRequestContext,
  email: string,
  password: string,
): Promise<{ accessToken: string; refreshToken: string }> {
  const response = await request.post(`${API_BASE}/api/auth/login`, {
    data: { email, password },
  });

  if (!response.ok()) {
    throw new Error(
      `Login failed for ${email}: ${response.status()} ${await response.text()}`,
    );
  }

  return response.json();
}

async function setTokensInBrowser(page: Page, user: TestUser): Promise<void> {
  await page.goto('/');
  await page.evaluate(
    ({ accessToken, refreshToken }) => {
      localStorage.setItem('vezha_access_token', accessToken);
      localStorage.setItem('vezha_refresh_token', refreshToken);
    },
    { accessToken: user.accessToken, refreshToken: user.refreshToken },
  );
  // Navigate after setting tokens so the app recognizes the session
  await page.goto('/dashboard');
}

export const test = base.extend<AuthFixtures>({
  apiContext: async ({ playwright }, use) => {
    const context = await playwright.request.newContext({
      baseURL: API_BASE,
    });
    await use(context);
    await context.dispose();
  },

  testUser: async ({ apiContext }, use) => {
    if (!cachedTestUser) {
      const uniqueId = Date.now().toString(36);
      cachedTestUser = await registerUser(
        apiContext,
        `e2e-user-${uniqueId}@test.vezha.io`,
        'TestPass123!',
        `E2E User ${uniqueId}`,
      );
    }
    await use(cachedTestUser);
  },

  adminUser: async ({ apiContext }, use) => {
    if (!cachedAdminUser) {
      const email = process.env.ADMIN_EMAIL ?? 'admin@vezha.io';
      const password = process.env.ADMIN_PASSWORD ?? 'AdminPass123!';
      try {
        cachedAdminUser = await registerUser(
          apiContext,
          email,
          password,
          'Platform Admin',
        );
      } catch {
        // Admin may need to already exist with platform admin rights
        const tokens = await loginUser(apiContext, email, password);
        cachedAdminUser = {
          email,
          password,
          name: 'Platform Admin',
          accessToken: tokens.accessToken,
          refreshToken: tokens.refreshToken,
        };
      }
    }
    await use(cachedAdminUser);
  },

  authenticatedPage: async ({ page, testUser }, use) => {
    await setTokensInBrowser(page, testUser);
    await use(page);
  },

  adminPage: async ({ browser, adminUser }, use) => {
    const context = await browser.newContext();
    const page = await context.newPage();
    await setTokensInBrowser(page, adminUser);
    await use(page);
    await context.close();
  },
});

export { expect } from '@playwright/test';
