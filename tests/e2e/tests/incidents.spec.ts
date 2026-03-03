import { test, expect } from '../fixtures/test-data.fixture';
import { IncidentsPage, IncidentDetailPage } from '../pages/incidents.page';

test.describe('Incidents', () => {
  test('should display incidents page heading', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/incidents/cluster/**', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const incidents = new IncidentsPage(page);
    await incidents.goto('cluster-1');
    await incidents.expectVisible();
  });

  test('should show empty state when no incidents', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/incidents/cluster/**', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const incidents = new IncidentsPage(page);
    await incidents.goto('cluster-1');
    await incidents.expectEmptyState();
  });

  test('should display incident cards with severity', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/incidents/cluster/cluster-inc', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'inc-1',
            clusterId: 'cluster-inc',
            serverId: 'srv-1',
            type: 'CpuThreshold',
            severity: 'Critical',
            isGlobal: false,
            startedAt: new Date(Date.now() - 3600000).toISOString(),
            endedAt: null,
            metadataJson: null,
          },
          {
            id: 'inc-2',
            clusterId: 'cluster-inc',
            serverId: null,
            type: 'ServerOffline',
            severity: 'Warn',
            isGlobal: true,
            startedAt: new Date(Date.now() - 7200000).toISOString(),
            endedAt: new Date(Date.now() - 3600000).toISOString(),
            metadataJson: null,
          },
        ]),
      }),
    );

    const incidents = new IncidentsPage(page);
    await incidents.goto('cluster-inc');

    await incidents.expectIncidentCard('CpuThreshold');
    await incidents.expectIncidentCard('ServerOffline');
    await incidents.expectSeverityChip('CpuThreshold', 'Critical');
    await incidents.expectSeverityChip('ServerOffline', 'Warn');
  });

  test('should navigate to incident detail', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/incidents/cluster/cluster-nav', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'inc-detail',
            clusterId: 'cluster-nav',
            serverId: null,
            type: 'MemoryThreshold',
            severity: 'Warn',
            isGlobal: false,
            startedAt: new Date().toISOString(),
            endedAt: null,
            metadataJson: null,
          },
        ]),
      }),
    );

    const incidents = new IncidentsPage(page);
    await incidents.goto('cluster-nav');
    await incidents.clickIncidentCard('MemoryThreshold');

    await page.waitForURL('**/incidents/inc-detail');
  });

  test('should display incident detail with events timeline', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/incidents/inc-full', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'inc-full',
          clusterId: 'cluster-1',
          serverId: 'srv-1',
          type: 'DiskThreshold',
          severity: 'Critical',
          isGlobal: false,
          startedAt: new Date(Date.now() - 3600000).toISOString(),
          endedAt: null,
          metadataJson: null,
        }),
      }),
    );

    await page.route('**/api/incidents/inc-full/events', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'evt-1',
            eventType: 'Opened',
            message: 'Incident opened: disk usage above 95%',
            createdAt: new Date(Date.now() - 3600000).toISOString(),
          },
          {
            id: 'evt-2',
            eventType: 'Escalated',
            message: 'Severity escalated to Critical',
            createdAt: new Date(Date.now() - 1800000).toISOString(),
          },
        ]),
      }),
    );

    const detail = new IncidentDetailPage(page);
    await detail.goto('inc-full');
    await detail.expectVisible();

    await expect(page.locator('.page-header h1')).toContainText('DiskThreshold');
    await detail.expectDetailValue('Cluster ID', 'cluster-1');
    await detail.expectDetailValue('Server ID', 'srv-1');
    await detail.expectSeverity('Critical');

    // Events
    await detail.expectEventsTimeline();
    await detail.expectEventEntry('Opened');
    await detail.expectEventEntry('Escalated');
  });

  test('should show empty events state', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/incidents/inc-no-events', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'inc-no-events',
          clusterId: 'cluster-1',
          serverId: null,
          type: 'Test',
          severity: 'Warn',
          isGlobal: false,
          startedAt: new Date().toISOString(),
          endedAt: null,
          metadataJson: null,
        }),
      }),
    );

    await page.route('**/api/incidents/inc-no-events/events', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const detail = new IncidentDetailPage(page);
    await detail.goto('inc-no-events');

    await expect(page.getByRole('heading', { name: 'No events' })).toBeVisible();
  });
});
