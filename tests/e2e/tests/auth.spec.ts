import { test, expect } from '../fixtures/auth.fixture';
import { LoginPage } from '../pages/login.page';

test.describe('Authentication', () => {
  test('should display the login page', async ({ page }) => {
    const loginPage = new LoginPage(page);
    await loginPage.goto();
    await loginPage.expectVisible();
  });

  test('should show validation error when submitting empty form', async ({ page }) => {
    const loginPage = new LoginPage(page);
    await loginPage.goto();
    await loginPage.submitButton.click();
    await loginPage.expectErrorMessage('Please enter email and password');
  });

  test('should show error for invalid credentials', async ({ page }) => {
    const loginPage = new LoginPage(page);
    await loginPage.goto();

    await page.route('**/api/auth/login', (route) =>
      route.fulfill({
        status: 401,
        contentType: 'application/json',
        body: JSON.stringify({ message: 'Invalid credentials' }),
      }),
    );

    await loginPage.login('wrong@email.com', 'wrongpassword123');
    await loginPage.expectErrorMessage('Login failed. Please try again.');
  });

  test('should login successfully with valid credentials', async ({ page }) => {
    const loginPage = new LoginPage(page);
    await loginPage.goto();

    const fakeToken = createFakeJwt({
      sub: 'user-1',
      email: 'test@vezha.io',
      is_platform_admin: 'False',
    });

    await page.route('**/api/auth/login', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          accessToken: fakeToken,
          refreshToken: 'fake-refresh-token',
          expiresAt: new Date(Date.now() + 3600 * 1000).toISOString(),
        }),
      }),
    );

    await loginPage.login('test@vezha.io', 'TestPass123!');
    await loginPage.expectNavigatedToDashboard();
  });

  test('should toggle password visibility', async ({ page }) => {
    const loginPage = new LoginPage(page);
    await loginPage.goto();

    await loginPage.passwordInput.fill('mysecretpassword');
    await expect(loginPage.passwordInput).toHaveAttribute('type', 'password');

    await loginPage.passwordToggle.click();
    await expect(loginPage.passwordInput).toHaveAttribute('type', 'text');

    await loginPage.passwordToggle.click();
    await expect(loginPage.passwordInput).toHaveAttribute('type', 'password');
  });

  test('should navigate to register page', async ({ page }) => {
    const loginPage = new LoginPage(page);
    await loginPage.goto();
    await loginPage.registerLink.click();
    await page.waitForURL('**/auth/register');
  });

  test('should display the registration form', async ({ page }) => {
    await page.goto('/auth/register');
    await expect(page.locator('.auth-card .ant-card-head-title', { hasText: 'Create Account' })).toBeVisible();
    await expect(page.getByPlaceholder('Name')).toBeVisible();
    await expect(page.getByPlaceholder('Email')).toBeVisible();
    await expect(page.getByPlaceholder('Password')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Create Account' })).toBeVisible();
  });

  test('should show validation error for short password on register', async ({ page }) => {
    await page.goto('/auth/register');

    await page.getByPlaceholder('Name').fill('Test User');
    await page.getByPlaceholder('Email').fill('newuser@test.com');
    await page.getByPlaceholder('Password').fill('short');
    await page.getByRole('button', { name: 'Create Account' }).click();

    await expect(page.locator('.error-message')).toContainText('Password must be at least 8 characters');
  });

  test('should register successfully', async ({ page }) => {
    await page.goto('/auth/register');

    const fakeToken = createFakeJwt({
      sub: 'user-new',
      email: 'newuser@test.com',
      is_platform_admin: 'False',
    });

    await page.route('**/api/auth/register', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          accessToken: fakeToken,
          refreshToken: 'fake-refresh-token',
          expiresAt: new Date(Date.now() + 3600 * 1000).toISOString(),
        }),
      }),
    );

    await page.getByPlaceholder('Name').fill('New User');
    await page.getByPlaceholder('Email').fill('newuser@test.com');
    await page.getByPlaceholder('Password').fill('StrongPass123!');
    await page.getByRole('button', { name: 'Create Account' }).click();

    await page.waitForURL('**/dashboard');
  });

  test('should redirect unauthenticated user to login', async ({ page }) => {
    // Clear any tokens
    await page.goto('/auth/login');
    await page.evaluate(() => {
      localStorage.removeItem('vezha_access_token');
      localStorage.removeItem('vezha_refresh_token');
    });

    await page.goto('/dashboard');
    await page.waitForURL('**/auth/login');
  });

  test('should logout and redirect to login', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    // Click user menu and logout
    await page.locator('button.user-btn').click();
    await page.locator('.cdk-overlay-container .ant-dropdown-menu-item', { hasText: 'Logout' }).click();

    await page.waitForURL('**/auth/login');

    // Verify tokens are removed
    const token = await page.evaluate(() => localStorage.getItem('vezha_access_token'));
    expect(token).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// Helper: create a fake JWT for mocked auth responses
// ---------------------------------------------------------------------------
function createFakeJwt(payload: {
  sub: string;
  email: string;
  is_platform_admin: string;
}): string {
  const header = btoa(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = btoa(
    JSON.stringify({
      ...payload,
      exp: Math.floor(Date.now() / 1000) + 3600,
      iat: Math.floor(Date.now() / 1000),
      token_type: 'access',
    }),
  );
  const signature = btoa('fake-signature');
  return `${header}.${body}.${signature}`;
}
