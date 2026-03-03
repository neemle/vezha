import { type Page, type Locator, expect } from '@playwright/test';

export class ClustersPage {
  readonly page: Page;
  readonly heading: Locator;
  readonly newClusterButton: Locator;
  readonly clusterCards: Locator;
  readonly emptyState: Locator;
  readonly loadingSpinner: Locator;

  // Create form
  readonly createFormCard: Locator;
  readonly clusterNameInput: Locator;
  readonly createSubmitButton: Locator;
  readonly cancelButton: Locator;

  constructor(page: Page) {
    this.page = page;
    this.heading = page.locator('.page-header h1');
    this.newClusterButton = page.getByRole('button', { name: 'New Cluster' });
    this.clusterCards = page.locator('.cluster-card, .data-table tbody tr.clickable-row');
    this.emptyState = page.locator('app-empty-state');
    this.loadingSpinner = page.locator('app-loading-spinner');

    this.createFormCard = page.locator('.create-form-card');
    this.clusterNameInput = page.locator('.create-form-card input[name="name"]');
    this.createSubmitButton = page.locator('.create-form-card button[type="submit"]');
    this.cancelButton = page.locator('.create-form-card button', { hasText: 'Cancel' });
  }

  async goto(): Promise<void> {
    await this.page.goto('/clusters');
  }

  async expectVisible(): Promise<void> {
    await expect(this.heading).toBeVisible();
  }

  async openCreateForm(): Promise<void> {
    await this.newClusterButton.click();
    await expect(this.createFormCard).toBeVisible();
  }

  async fillCreateForm(clusterName: string): Promise<void> {
    await this.clusterNameInput.fill(clusterName);
  }

  async submitCreateForm(): Promise<void> {
    await this.createSubmitButton.click();
  }

  async expectClusterCard(name: string): Promise<void> {
    await expect(this.page.locator('.cluster-card, .data-table tbody tr.clickable-row', { hasText: name })).toBeVisible();
  }

  async expectClusterCardNotVisible(name: string): Promise<void> {
    await expect(this.page.locator('.cluster-card, .data-table tbody tr.clickable-row', { hasText: name })).not.toBeVisible();
  }

  async clickClusterCard(name: string): Promise<void> {
    await this.page.locator('.cluster-card, .data-table tbody tr.clickable-row', { hasText: name }).first().click();
  }

  async expectSnackbar(text: string): Promise<void> {
    await expect(this.page.locator('.ant-message-notice-content', { hasText: text })).toBeVisible();
  }
}

export class ClusterDetailPage {
  readonly page: Page;
  readonly heading: Locator;
  readonly detailCard: Locator;
  readonly editCard: Locator;
  readonly nameInput: Locator;
  readonly offlineThresholdInput: Locator;
  readonly saveButton: Locator;
  readonly serversButton: Locator;
  readonly incidentsButton: Locator;
  readonly auditButton: Locator;
  readonly loadingSpinner: Locator;
  readonly errorMessage: Locator;

  constructor(page: Page) {
    this.page = page;
    this.heading = page.locator('.page-header h1');
    this.detailCard = page.locator('.detail-card');
    this.editCard = page.locator('.edit-card');
    this.nameInput = page.locator('.edit-card input[name="name"]');
    this.offlineThresholdInput = page.locator('.edit-card input[name="offlineThreshold"]');
    this.saveButton = page.getByRole('button', { name: 'Save Changes' });
    this.serversButton = page.getByRole('button', { name: 'Servers' });
    this.incidentsButton = page.getByRole('button', { name: 'Incidents' });
    this.auditButton = page.getByRole('button', { name: 'Audit Log' });
    this.loadingSpinner = page.locator('app-loading-spinner');
    this.errorMessage = page.locator('.error-message');
  }

  async goto(id: string): Promise<void> {
    await this.page.goto(`/clusters/${id}`);
  }

  async expectVisible(name: string): Promise<void> {
    await expect(this.heading).toContainText(name);
    await expect(this.detailCard).toBeVisible();
  }

  async updateName(newName: string): Promise<void> {
    await this.nameInput.clear();
    await this.nameInput.fill(newName);
    await this.saveButton.click();
  }

  async updateOfflineThreshold(seconds: number): Promise<void> {
    await this.offlineThresholdInput.clear();
    await this.offlineThresholdInput.fill(seconds.toString());
    await this.saveButton.click();
  }

  async expectDetailValue(label: string, value: string): Promise<void> {
    const detailItem = this.page
      .locator('.detail-item')
      .filter({
        has: this.page.locator('.detail-label', {
          hasText: new RegExp(`^${label}$`),
        }),
      })
      .first();
    await expect(detailItem.locator('.detail-value')).toContainText(value);
  }

  async expectSnackbar(text: string): Promise<void> {
    await expect(this.page.locator('.ant-message-notice-content', { hasText: text })).toBeVisible();
  }
}
