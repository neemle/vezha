import { test, expect } from '../fixtures/test-data.fixture';
import { AlertRulesPage } from '../pages/alert-rules.page';

test.describe('Alert Rules', () => {
  test('should display alert rules page heading', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/alert-rules', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );
    await page.route('**/api/clusters', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const alertRules = new AlertRulesPage(page);
    await alertRules.goto();
    await alertRules.expectVisible();
  });

  test('should show empty state when no rules exist', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/alert-rules', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );
    await page.route('**/api/clusters', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const alertRules = new AlertRulesPage(page);
    await alertRules.goto();

    await expect(page.getByText('No alert rules')).toBeVisible();
  });

  test('should display existing alert rules', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/alert-rules', (route) => {
      if (route.request().method() === 'GET') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify([
            {
              id: 'rule-1',
              userId: 'user-1',
              clusterId: 'c1',
              metricKey: 'cpu.total_pct',
              dimensionFilterJson: null,
              comparator: 'Above',
              warnEnabled: true,
              warnThreshold: 80,
              critEnabled: true,
              critThreshold: 95,
              cooldownSeconds: 300,
              channelsJson: null,
              createdAt: new Date().toISOString(),
            },
          ]),
        });
      }
      return route.continue();
    });
    await page.route('**/api/clusters', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const alertRules = new AlertRulesPage(page);
    await alertRules.goto();

    await alertRules.expectRuleCard('cpu.total_pct');
    await expect(page.getByText('Warn: 80')).toBeVisible();
    await expect(page.getByText('Crit: 95')).toBeVisible();
  });

  test('should open create rule form', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/alert-rules', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );
    await page.route('**/api/clusters', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const alertRules = new AlertRulesPage(page);
    await alertRules.goto();
    await alertRules.openCreateForm();

    await expect(page.locator('.create-form-card .ant-card-head-title', { hasText: 'Create Alert Rule' })).toBeVisible();
  });

  test('should create a new alert rule', async ({ authenticatedPage }) => {
    const page = authenticatedPage;
    let ruleCreated = false;

    await page.route('**/api/alert-rules', (route) => {
      if (route.request().method() === 'POST') {
        ruleCreated = true;
        return route.fulfill({
          status: 201,
          contentType: 'application/json',
          body: JSON.stringify({
            id: 'new-rule',
            userId: 'user-1',
            clusterId: 'c1',
            metricKey: 'mem.ram_used_mib',
            dimensionFilterJson: null,
            comparator: 'Above',
            warnEnabled: true,
            warnThreshold: 70,
            critEnabled: false,
            critThreshold: null,
            cooldownSeconds: 300,
            channelsJson: null,
            createdAt: new Date().toISOString(),
          }),
        });
      }
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(
          ruleCreated
            ? [
                {
                  id: 'new-rule',
                  userId: 'user-1',
                  clusterId: 'c1',
                  metricKey: 'mem.ram_used_mib',
                  comparator: 'Above',
                  warnEnabled: true,
                  warnThreshold: 70,
                  critEnabled: false,
                  critThreshold: null,
                  cooldownSeconds: 300,
                  channelsJson: null,
                  createdAt: new Date().toISOString(),
                },
              ]
            : [],
        ),
      });
    });
    await page.route('**/api/clusters', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'c1',
            ownerId: 'user-1',
            name: 'Test Cluster',
            offlineThresholdSeconds: 120,
            createdAt: new Date().toISOString(),
          },
        ]),
      }),
    );

    const alertRules = new AlertRulesPage(page);
    await alertRules.goto();
    await alertRules.openCreateForm();
    await alertRules.fillCreateForm('Test Cluster', 'mem.ram_used_mib', 'Above', {
      warnEnabled: true,
      warnThreshold: 70,
    });
    await alertRules.submitCreateForm();

    await alertRules.expectSnackbar('Alert rule created');
    await alertRules.expectRuleCard('mem.ram_used_mib');
  });

  test('should cancel create form', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/alert-rules', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );
    await page.route('**/api/clusters', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const alertRules = new AlertRulesPage(page);
    await alertRules.goto();
    await alertRules.openCreateForm();
    await alertRules.cancelButton.click();

    await expect(alertRules.createFormCard).not.toBeVisible();
  });

  test('should delete alert rule with confirmation', async ({ authenticatedPage }) => {
    const page = authenticatedPage;
    let deleted = false;

    await page.route('**/api/alert-rules', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(
          deleted
            ? []
            : [
                {
                  id: 'del-rule',
                  userId: 'user-1',
                  clusterId: 'c1',
                  metricKey: 'disk.read_iops',
                  comparator: 'Above',
                  warnEnabled: true,
                  warnThreshold: 90,
                  critEnabled: false,
                  critThreshold: null,
                  cooldownSeconds: 300,
                  channelsJson: null,
                  createdAt: new Date().toISOString(),
                },
              ],
        ),
      }),
    );
    await page.route('**/api/alert-rules/del-rule', (route) => {
      if (route.request().method() === 'DELETE') {
        deleted = true;
        return route.fulfill({ status: 204 });
      }
      return route.continue();
    });
    await page.route('**/api/clusters', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const alertRules = new AlertRulesPage(page);
    await alertRules.goto();
    await alertRules.expectRuleCard('disk.read_iops');
    await alertRules.deleteRule('disk.read_iops');

    // Confirm dialog appears
    await expect(page.getByText('Are you sure you want to delete')).toBeVisible();
    await alertRules.confirmDelete();

    await alertRules.expectSnackbar('Rule deleted');
  });

  test('should cancel delete dialog', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/alert-rules', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'keep-rule',
            userId: 'user-1',
            clusterId: 'c1',
            metricKey: 'net.rx_kib_s',
            comparator: 'Above',
            warnEnabled: true,
            warnThreshold: 1000000,
            critEnabled: false,
            critThreshold: null,
            cooldownSeconds: 300,
            channelsJson: null,
            createdAt: new Date().toISOString(),
          },
        ]),
      }),
    );
    await page.route('**/api/clusters', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const alertRules = new AlertRulesPage(page);
    await alertRules.goto();
    await alertRules.deleteRule('net.rx_kib_s');

    await expect(page.getByText('Are you sure you want to delete')).toBeVisible();
    await alertRules.cancelDelete();

    // Rule still visible
    await alertRules.expectRuleCard('net.rx_kib_s');
  });

  test('should show error when list API returns 500', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/alert-rules', (route) =>
      route.fulfill({
        status: 500,
        contentType: 'application/json',
        body: JSON.stringify({ error: 'Internal Server Error' }),
      }),
    );
    await page.route('**/api/clusters', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const alertRules = new AlertRulesPage(page);
    await alertRules.goto();

    await expect(page.locator('.error-message')).toBeVisible();
    await expect(page.locator('.error-message')).toContainText('Failed to load rules');
  });

  test('should show error snackbar when create returns 403', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/alert-rules', (route) => {
      if (route.request().method() === 'POST') {
        return route.fulfill({
          status: 403,
          contentType: 'application/json',
          body: JSON.stringify({ error: 'Forbidden' }),
        });
      }
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: '[]',
      });
    });
    await page.route('**/api/clusters', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'c1',
            ownerId: 'user-1',
            name: 'Test Cluster',
            offlineThresholdSeconds: 120,
            createdAt: new Date().toISOString(),
          },
        ]),
      }),
    );

    const alertRules = new AlertRulesPage(page);
    await alertRules.goto();
    await alertRules.openCreateForm();
    await alertRules.fillCreateForm('Test Cluster', 'cpu.total_pct', 'Above', {
      warnEnabled: true,
      warnThreshold: 80,
    });
    await alertRules.submitCreateForm();

    await alertRules.expectSnackbar('Forbidden');
  });

  test('should create rule with both warn and crit thresholds', async ({ authenticatedPage }) => {
    const page = authenticatedPage;
    let ruleCreated = false;

    await page.route('**/api/alert-rules', (route) => {
      if (route.request().method() === 'POST') {
        const body = route.request().postDataJSON();
        // Verify both thresholds are sent
        if (body.warnEnabled && body.critEnabled && body.warnThreshold === 75 && body.critThreshold === 95) {
          ruleCreated = true;
          return route.fulfill({
            status: 201,
            contentType: 'application/json',
            body: JSON.stringify({
              id: 'dual-rule',
              userId: 'user-1',
              clusterId: 'c1',
              metricKey: 'cpu.total_pct',
              dimensionFilterJson: null,
              comparator: 'Above',
              warnEnabled: true,
              warnThreshold: 75,
              critEnabled: true,
              critThreshold: 95,
              cooldownSeconds: 60,
              channelsJson: null,
              createdAt: new Date().toISOString(),
            }),
          });
        }
        return route.fulfill({ status: 400, contentType: 'application/json', body: '{"error":"bad"}' });
      }
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(
          ruleCreated
            ? [
                {
                  id: 'dual-rule',
                  userId: 'user-1',
                  clusterId: 'c1',
                  metricKey: 'cpu.total_pct',
                  comparator: 'Above',
                  warnEnabled: true,
                  warnThreshold: 75,
                  critEnabled: true,
                  critThreshold: 95,
                  cooldownSeconds: 60,
                  channelsJson: null,
                  createdAt: new Date().toISOString(),
                },
              ]
            : [],
        ),
      });
    });
    await page.route('**/api/clusters', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'c1',
            ownerId: 'user-1',
            name: 'Test Cluster',
            offlineThresholdSeconds: 120,
            createdAt: new Date().toISOString(),
          },
        ]),
      }),
    );

    const alertRules = new AlertRulesPage(page);
    await alertRules.goto();
    await alertRules.openCreateForm();
    await alertRules.fillCreateForm('Test Cluster', 'cpu.total_pct', 'Above', {
      warnEnabled: true,
      warnThreshold: 75,
      critEnabled: true,
      critThreshold: 95,
      cooldown: 60,
    });
    await alertRules.submitCreateForm();

    await alertRules.expectSnackbar('Alert rule created');
    await alertRules.expectRuleCard('cpu.total_pct');
    await expect(page.getByText('Warn: 75')).toBeVisible();
    await expect(page.getByText('Crit: 95')).toBeVisible();
  });

  test('should display multiple rules', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/alert-rules', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'r1',
            userId: 'user-1',
            clusterId: 'c1',
            metricKey: 'cpu.total_pct',
            dimensionFilterJson: null,
            comparator: 'Above',
            warnEnabled: true,
            warnThreshold: 80,
            critEnabled: false,
            critThreshold: null,
            cooldownSeconds: 300,
            channelsJson: null,
            createdAt: new Date().toISOString(),
          },
          {
            id: 'r2',
            userId: 'user-1',
            clusterId: 'c1',
            metricKey: 'mem.ram_used_mib',
            dimensionFilterJson: null,
            comparator: 'Above',
            warnEnabled: false,
            warnThreshold: null,
            critEnabled: true,
            critThreshold: 90,
            cooldownSeconds: 600,
            channelsJson: null,
            createdAt: new Date().toISOString(),
          },
          {
            id: 'r3',
            userId: 'user-1',
            clusterId: 'c2',
            metricKey: 'disk.write_iops',
            dimensionFilterJson: null,
            comparator: 'Below',
            warnEnabled: true,
            warnThreshold: 10,
            critEnabled: true,
            critThreshold: 5,
            cooldownSeconds: 120,
            channelsJson: null,
            createdAt: new Date().toISOString(),
          },
        ]),
      }),
    );
    await page.route('**/api/clusters', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const alertRules = new AlertRulesPage(page);
    await alertRules.goto();

    await alertRules.expectRuleCard('cpu.total_pct');
    await alertRules.expectRuleCard('mem.ram_used_mib');
    await alertRules.expectRuleCard('disk.write_iops');

    const cards = alertRules.ruleCards;
    await expect(cards).toHaveCount(3);
  });

  test('should show error snackbar when delete fails', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/alert-rules', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'fail-del',
            userId: 'user-1',
            clusterId: 'c1',
            metricKey: 'fs.free_mib',
            comparator: 'Below',
            warnEnabled: true,
            warnThreshold: 1024,
            critEnabled: false,
            critThreshold: null,
            cooldownSeconds: 300,
            channelsJson: null,
            createdAt: new Date().toISOString(),
          },
        ]),
      }),
    );
    await page.route('**/api/alert-rules/fail-del', (route) => {
      if (route.request().method() === 'DELETE') {
        return route.fulfill({ status: 500, contentType: 'application/json', body: '{"error":"server error"}' });
      }
      return route.continue();
    });
    await page.route('**/api/clusters', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const alertRules = new AlertRulesPage(page);
    await alertRules.goto();
    await alertRules.deleteRule('fs.free_mib');
    await alertRules.confirmDelete();

    await alertRules.expectSnackbar('Failed to delete rule');
  });
});
