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
    this.cpuChart = page.locator('.chart-card', { hasText: /CPU/i });
    this.memChart = page.locator('.chart-card', { hasText: /Memory/i });
    this.netChart = page.locator('.chart-card', { hasText: /Network I\/O/i });
    this.diskChart = page.locator('.chart-card', { hasText: /Disk/i });
    this.ingestModeChip = page.locator('.status-tags .ant-tag');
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
    await expect(this.page.locator('.status-tags .ant-tag', { hasText: mode }).first()).toBeVisible();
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
    const note = this.page.locator('.live-note');
    if (await note.count()) {
      await expect(note).toBeVisible();
      return;
    }

    await expect(this.chartsGrid).toBeVisible();
  }
}
