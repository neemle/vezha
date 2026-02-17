import { type Page, type Locator, expect } from '@playwright/test';

export class DashboardPage {
  readonly page: Page;
  readonly heading: Locator;
  readonly clusterCards: Locator;
  readonly statValue: Locator;
  readonly sectionTitle: Locator;
  readonly emptyState: Locator;
  readonly loadingSpinner: Locator;

  constructor(page: Page) {
    this.page = page;
    this.heading = page.getByRole('heading', { name: 'Dashboard' });
    this.clusterCards = page.locator('.cluster-card');
    this.statValue = page.locator('.stat-value');
    this.sectionTitle = page.locator('.section-title', { hasText: 'Your Clusters' });
    this.emptyState = page.locator('app-empty-state');
    this.loadingSpinner = page.locator('app-loading-spinner');
  }

  async goto(): Promise<void> {
    await this.page.goto('/dashboard');
  }

  async expectVisible(): Promise<void> {
    await expect(this.heading).toBeVisible();
  }

  async expectClusters(count: number): Promise<void> {
    await expect(this.clusterCards).toHaveCount(count);
  }

  async expectEmptyState(): Promise<void> {
    await expect(this.emptyState).toBeVisible();
    await expect(this.page.getByText('No clusters yet')).toBeVisible();
  }

  async clickClusterCard(name: string): Promise<void> {
    await this.page.locator('.cluster-card', { hasText: name }).click();
  }

  async clickServersButton(clusterName: string): Promise<void> {
    const card = this.page.locator('.cluster-card', { hasText: clusterName });
    await card.getByRole('button', { name: 'Servers' }).click();
  }

  async clickIncidentsButton(clusterName: string): Promise<void> {
    const card = this.page.locator('.cluster-card', { hasText: clusterName });
    await card.getByRole('button', { name: 'Incidents' }).click();
  }

  async clickAuditButton(clusterName: string): Promise<void> {
    const card = this.page.locator('.cluster-card', { hasText: clusterName });
    await card.getByRole('button', { name: 'Audit' }).click();
  }
}
