import { type Page, type Locator, expect } from '@playwright/test';

export class LiveViewPage {
  readonly page: Page;
  readonly heading: Locator;
  readonly chartsGrid: Locator;
  readonly cpuChart: Locator;
  readonly memChart: Locator;
  readonly netChart: Locator;
  readonly diskChart: Locator;
  readonly ingestModeChip: Locator;
  readonly emptyState: Locator;
  readonly loadingSpinner: Locator;
  readonly errorMessage: Locator;
  readonly liveNote: Locator;

  constructor(page: Page) {
    this.page = page;
    this.heading = page.locator('.page-header h1');
    this.chartsGrid = page.locator('.charts-grid');
    this.cpuChart = page.locator('mat-card', { hasText: 'CPU Usage' });
    this.memChart = page.locator('mat-card', { hasText: 'Memory Usage' });
    this.netChart = page.locator('mat-card', { hasText: 'Network I/O' });
    this.diskChart = page.locator('mat-card', { hasText: 'Disk I/O' });
    this.ingestModeChip = page.locator('mat-chip');
    this.emptyState = page.locator('app-empty-state');
    this.loadingSpinner = page.locator('app-loading-spinner');
    this.errorMessage = page.locator('.error-message');
    this.liveNote = page.locator('.live-note');
  }

  async goto(serverId: string): Promise<void> {
    await this.page.goto(`/live-view/${serverId}`);
  }

  async expectVisible(): Promise<void> {
    await expect(this.heading).toBeVisible();
  }

  async expectServerName(name: string): Promise<void> {
    await expect(this.heading).toContainText(name);
  }

  async expectIngestMode(mode: string): Promise<void> {
    await expect(this.ingestModeChip).toContainText(mode);
  }

  async expectChartsVisible(): Promise<void> {
    await expect(this.chartsGrid).toBeVisible();
    await expect(this.cpuChart).toBeVisible();
    await expect(this.memChart).toBeVisible();
    await expect(this.netChart).toBeVisible();
    await expect(this.diskChart).toBeVisible();
  }

  async expectIngestNotActive(): Promise<void> {
    await expect(this.emptyState).toBeVisible();
    await expect(this.page.getByText('Ingest is not active')).toBeVisible();
  }

  async expectError(): Promise<void> {
    await expect(this.errorMessage).toBeVisible();
  }

  async expectLiveNote(): Promise<void> {
    await expect(this.liveNote).toBeVisible();
    await expect(this.liveNote).toContainText('Charts will populate');
  }
}
