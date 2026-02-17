import { test, expect } from '../fixtures/test-data.fixture';
import { AuditPage } from '../pages/audit.page';

test.describe('Audit Log', () => {
  test('should display audit log page heading', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/audit/cluster/**', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ total: 0, page: 1, pageSize: 50, items: [] }),
      }),
    );

    const audit = new AuditPage(page);
    await audit.goto('cluster-1');
    await audit.expectVisible();
  });

  test('should show empty state when no audit entries', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/audit/cluster/**', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ total: 0, page: 1, pageSize: 50, items: [] }),
      }),
    );

    const audit = new AuditPage(page);
    await audit.goto('cluster-1');
    await audit.expectEmptyState();
  });

  test('should display audit log table with correct columns', async ({ authenticatedPage }) => {
    const page = authenticatedPage;
    const items = [
      {
        id: 'audit-1',
        clusterId: 'cluster-tbl',
        actorType: 'User',
        actorId: 'user-1',
        action: 'ClusterCreated',
        resourceType: 'Cluster',
        resourceId: 'cluster-tbl',
        metadataJson: null,
        ip: '192.168.1.1',
        createdAt: new Date(Date.now() - 3600000).toISOString(),
      },
      {
        id: 'audit-2',
        clusterId: 'cluster-tbl',
        actorType: 'System',
        actorId: 'system',
        action: 'AlertRuleCreated',
        resourceType: 'AlertRule',
        resourceId: 'rule-1',
        metadataJson: null,
        ip: null,
        createdAt: new Date(Date.now() - 7200000).toISOString(),
      },
    ];

    await page.route('**/api/audit/cluster/cluster-tbl**', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ total: 2, page: 1, pageSize: 50, items }),
      }),
    );

    const audit = new AuditPage(page);
    await audit.goto('cluster-tbl');

    await audit.expectTableVisible();
    await audit.expectColumns(['Time', 'Action', 'Actor Type', 'Actor ID', 'Resource', 'IP']);
    await expect(page.getByText('ClusterCreated')).toBeVisible();
    await expect(page.getByText('AlertRuleCreated')).toBeVisible();
  });

  test('should show paginator when entries exist', async ({ authenticatedPage }) => {
    const page = authenticatedPage;
    const items = Array.from({ length: 5 }, (_, i) => ({
      id: `audit-${i}`,
      clusterId: 'cluster-pag',
      actorType: 'User',
      actorId: 'user-1',
      action: `Action${i}`,
      resourceType: 'Cluster',
      resourceId: `res-${i}`,
      metadataJson: null,
      ip: '10.0.0.1',
      createdAt: new Date(Date.now() - i * 3600000).toISOString(),
    }));

    await page.route('**/api/audit/cluster/cluster-pag**', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ total: 100, page: 1, pageSize: 50, items }),
      }),
    );

    const audit = new AuditPage(page);
    await audit.goto('cluster-pag');

    await audit.expectTableVisible();
    await audit.expectPaginator();
  });

  test('should show error when audit load fails', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/audit/cluster/**', (route) =>
      route.fulfill({
        status: 500,
        contentType: 'application/json',
        body: JSON.stringify({ message: 'Server error' }),
      }),
    );

    const audit = new AuditPage(page);
    await audit.goto('cluster-err');

    await expect(page.locator('.error-message')).toBeVisible();
    await expect(page.locator('.error-message')).toContainText('Failed to load audit log');
  });
});
