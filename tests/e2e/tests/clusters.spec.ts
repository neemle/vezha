import { test, expect } from '../fixtures/test-data.fixture';
import { ClustersPage, ClusterDetailPage } from '../pages/clusters.page';

test.describe('Clusters', () => {
  test('should display clusters page heading', async ({ authenticatedPage }) => {
    const clusters = new ClustersPage(authenticatedPage);
    await clusters.goto();
    await clusters.expectVisible();
  });

  test('should show empty state when no clusters', async ({ authenticatedPage }) => {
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

    const clusters = new ClustersPage(page);
    await clusters.goto();

    await expect(page.getByText('No clusters')).toBeVisible();
  });

  test('should display list of clusters', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/clusters', (route) => {
      if (route.request().method() === 'GET') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify([
            {
              id: 'c1',
              ownerId: 'user-1',
              name: 'Alpha Cluster',
              offlineThresholdSeconds: 120,
              createdAt: new Date().toISOString(),
            },
            {
              id: 'c2',
              ownerId: 'user-1',
              name: 'Beta Cluster',
              offlineThresholdSeconds: 60,
              createdAt: new Date().toISOString(),
            },
          ]),
        });
      }
      return route.continue();
    });

    const clusters = new ClustersPage(page);
    await clusters.goto();

    await clusters.expectClusterCard('Alpha Cluster');
    await clusters.expectClusterCard('Beta Cluster');
  });

  test('should open create cluster form', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/clusters', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const clusters = new ClustersPage(page);
    await clusters.goto();
    await clusters.openCreateForm();

    await expect(page.getByText('Create Cluster')).toBeVisible();
  });

  test('should close create form with cancel', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/clusters', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );

    const clusters = new ClustersPage(page);
    await clusters.goto();
    await clusters.openCreateForm();
    await clusters.cancelButton.click();

    await expect(clusters.createFormCard).not.toBeVisible();
  });

  test('should create a new cluster successfully', async ({ authenticatedPage }) => {
    const page = authenticatedPage;
    let clusterCreated = false;

    await page.route('**/api/clusters', (route) => {
      if (route.request().method() === 'POST') {
        clusterCreated = true;
        return route.fulfill({
          status: 201,
          contentType: 'application/json',
          body: JSON.stringify({
            id: 'new-cluster-id',
            ownerId: 'user-1',
            name: 'New Cluster',
            offlineThresholdSeconds: 120,
            createdAt: new Date().toISOString(),
          }),
        });
      }
      // After creation, return the new cluster in list
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(
          clusterCreated
            ? [
                {
                  id: 'new-cluster-id',
                  ownerId: 'user-1',
                  name: 'New Cluster',
                  offlineThresholdSeconds: 120,
                  createdAt: new Date().toISOString(),
                },
              ]
            : [],
        ),
      });
    });

    const clusters = new ClustersPage(page);
    await clusters.goto();
    await clusters.openCreateForm();
    await clusters.fillCreateForm('New Cluster');
    await clusters.submitCreateForm();

    await clusters.expectSnackbar('Cluster created');
    await clusters.expectClusterCard('New Cluster');
  });

  test('should navigate to cluster detail page', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/clusters', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'detail-cluster',
            ownerId: 'user-1',
            name: 'Detail Cluster',
            offlineThresholdSeconds: 120,
            createdAt: new Date().toISOString(),
          },
        ]),
      }),
    );

    const clusters = new ClustersPage(page);
    await clusters.goto();
    await clusters.clickClusterCard('Detail Cluster');

    await page.waitForURL('**/clusters/detail-cluster');
  });

  test('should display cluster detail page', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/clusters/cluster-123', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'cluster-123',
          ownerId: 'user-1',
          name: 'My Cluster',
          offlineThresholdSeconds: 120,
          createdAt: new Date().toISOString(),
        }),
      }),
    );

    const detail = new ClusterDetailPage(page);
    await detail.goto('cluster-123');
    await detail.expectVisible('My Cluster');
  });

  test('should update cluster name', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/clusters/cluster-edit', (route) => {
      if (route.request().method() === 'PUT') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            id: 'cluster-edit',
            ownerId: 'user-1',
            name: 'Updated Cluster Name',
            offlineThresholdSeconds: 120,
            createdAt: new Date().toISOString(),
          }),
        });
      }
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'cluster-edit',
          ownerId: 'user-1',
          name: 'Original Name',
          offlineThresholdSeconds: 120,
          createdAt: new Date().toISOString(),
        }),
      });
    });

    const detail = new ClusterDetailPage(page);
    await detail.goto('cluster-edit');
    await detail.expectVisible('Original Name');
    await detail.updateName('Updated Cluster Name');
    await detail.expectSnackbar('Cluster updated');
  });

  test('should show detail values correctly', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/clusters/cluster-vals', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'cluster-vals',
          ownerId: 'owner-values',
          name: 'Values Cluster',
          offlineThresholdSeconds: 180,
          createdAt: new Date().toISOString(),
        }),
      }),
    );

    const detail = new ClusterDetailPage(page);
    await detail.goto('cluster-vals');
    await detail.expectDetailValue('ID', 'cluster-vals');
    await detail.expectDetailValue('Owner ID', 'owner-values');
    await detail.expectDetailValue('Offline Threshold', '180 seconds');
  });

  test('should navigate to servers from detail page', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/clusters/cluster-nav', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'cluster-nav',
          ownerId: 'user-1',
          name: 'Nav Cluster',
          offlineThresholdSeconds: 120,
          createdAt: new Date().toISOString(),
        }),
      }),
    );

    const detail = new ClusterDetailPage(page);
    await detail.goto('cluster-nav');
    await detail.serversButton.click();

    await page.waitForURL('**/servers/cluster/cluster-nav');
  });

  test('should navigate to incidents from detail page', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/clusters/cluster-inc', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          id: 'cluster-inc',
          ownerId: 'user-1',
          name: 'Inc Cluster',
          offlineThresholdSeconds: 120,
          createdAt: new Date().toISOString(),
        }),
      }),
    );

    const detail = new ClusterDetailPage(page);
    await detail.goto('cluster-inc');
    await detail.incidentsButton.click();

    await page.waitForURL('**/incidents/cluster/cluster-inc');
  });

  test('should show error when cluster detail fails to load', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/clusters/cluster-err', (route) =>
      route.fulfill({
        status: 404,
        contentType: 'application/json',
        body: JSON.stringify({ message: 'Not found' }),
      }),
    );

    const detail = new ClusterDetailPage(page);
    await detail.goto('cluster-err');

    await expect(detail.errorMessage).toBeVisible();
    await expect(detail.errorMessage).toContainText('Failed to load cluster');
  });
});
