import { test, expect } from '../fixtures/test-data.fixture';
import { DashboardPage } from '../pages/dashboard.page';

test.describe('Dashboard', () => {
  test('should display the dashboard heading', async ({ authenticatedPage }) => {
    const dashboard = new DashboardPage(authenticatedPage);
    await dashboard.goto();
    await dashboard.expectVisible();
  });

  test('should show empty state when no clusters exist', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/clusters', (route) => {
      if (route.request().method() === 'GET') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify([]),
        });
      }
      return route.continue();
    });

    const dashboard = new DashboardPage(page);
    await dashboard.goto();
    await dashboard.expectEmptyState();
  });

  test('should display cluster cards when clusters exist', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/clusters', (route) => {
      if (route.request().method() === 'GET') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify([
            {
              id: 'cluster-1',
              ownerId: 'user-1',
              name: 'Production Cluster',
              offlineThresholdSeconds: 120,
              createdAt: new Date().toISOString(),
            },
            {
              id: 'cluster-2',
              ownerId: 'user-1',
              name: 'Staging Cluster',
              offlineThresholdSeconds: 60,
              createdAt: new Date().toISOString(),
            },
          ]),
        });
      }
      return route.continue();
    });

    const dashboard = new DashboardPage(page);
    await dashboard.goto();

    await expect(page.getByText('Your Clusters')).toBeVisible();
    await dashboard.expectClusters(2);
    await expect(page.getByText('Production Cluster')).toBeVisible();
    await expect(page.getByText('Staging Cluster')).toBeVisible();
  });

  test('should show cluster count in stats', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/clusters', (route) => {
      if (route.request().method() === 'GET') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify([
            {
              id: 'cluster-1',
              ownerId: 'user-1',
              name: 'Cluster A',
              offlineThresholdSeconds: 120,
              createdAt: new Date().toISOString(),
            },
          ]),
        });
      }
      return route.continue();
    });

    const dashboard = new DashboardPage(page);
    await dashboard.goto();

    await expect(page.locator('.stat-value')).toHaveText('1');
    await expect(page.locator('.stat-label')).toHaveText('Clusters');
  });

  test('should navigate to cluster detail on card click', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/clusters', (route) => {
      if (route.request().method() === 'GET') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify([
            {
              id: 'cluster-abc',
              ownerId: 'user-1',
              name: 'Test Cluster',
              offlineThresholdSeconds: 90,
              createdAt: new Date().toISOString(),
            },
          ]),
        });
      }
      return route.continue();
    });

    const dashboard = new DashboardPage(page);
    await dashboard.goto();
    await dashboard.clickClusterCard('Test Cluster');

    await page.waitForURL('**/clusters/cluster-abc');
  });

  test('should navigate to servers page from cluster card button', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/clusters', (route) => {
      if (route.request().method() === 'GET') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify([
            {
              id: 'cluster-nav',
              ownerId: 'user-1',
              name: 'Nav Cluster',
              offlineThresholdSeconds: 60,
              createdAt: new Date().toISOString(),
            },
          ]),
        });
      }
      return route.continue();
    });

    const dashboard = new DashboardPage(page);
    await dashboard.goto();
    await dashboard.clickServersButton('Nav Cluster');

    await page.waitForURL('**/servers/cluster/cluster-nav');
  });

  test('should show error when cluster load fails', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/clusters', (route) => {
      if (route.request().method() === 'GET') {
        return route.fulfill({
          status: 500,
          contentType: 'application/json',
          body: JSON.stringify({ message: 'Internal server error' }),
        });
      }
      return route.continue();
    });

    const dashboard = new DashboardPage(page);
    await dashboard.goto();

    await expect(page.locator('.error-message')).toBeVisible();
    await expect(page.locator('.error-message')).toContainText('Failed to load clusters');
  });
});
