import { type Page, type Locator, expect } from '@playwright/test';

export class PrometheusPage {
  readonly page: Page;
  readonly heading: Locator;
  readonly description: Locator;
  readonly userSelect: Locator;
  readonly fetchMetricsButton: Locator;
  readonly endpointCard: Locator;
  readonly endpointUrl: Locator;
  readonly metricsOutput: Locator;
  readonly metricsCard: Locator;
  readonly loadingSpinner: Locator;
  readonly errorMessage: Locator;

  constructor(page: Page) {
    this.page = page;
    this.heading = page.getByRole('heading', { name: 'Prometheus Export' });
    this.description = page.locator('.description');
    this.userSelect = page.locator('.controls-card mat-select');
    this.fetchMetricsButton = page.getByRole('button', { name: 'Fetch Metrics' });
    this.endpointCard = page.locator('.endpoint-card');
    this.endpointUrl = page.locator('.endpoint-url');
    this.metricsOutput = page.locator('.metrics-output');
    this.metricsCard = page.locator('.metrics-card');
    this.loadingSpinner = page.locator('app-loading-spinner');
    this.errorMessage = page.locator('.error-message');
  }

  async goto(): Promise<void> {
    await this.page.goto('/prometheus');
  }

  async expectVisible(): Promise<void> {
    await expect(this.heading).toBeVisible();
    await expect(this.description).toBeVisible();
  }

  async selectUser(name: string): Promise<void> {
    await this.userSelect.click();
    await this.page.getByRole('option', { name }).click();
  }

  async clickFetchMetrics(): Promise<void> {
    await this.fetchMetricsButton.click();
  }

  async expectEndpointCard(userId: string): Promise<void> {
    await expect(this.endpointCard).toBeVisible();
    await expect(this.endpointUrl).toContainText(`/api/prometheus/user/${userId}`);
  }

  async expectMetricsOutput(): Promise<void> {
    await expect(this.metricsCard).toBeVisible();
    await expect(this.metricsOutput).toBeVisible();
  }

  async expectMetricsContain(text: string): Promise<void> {
    await expect(this.metricsOutput).toContainText(text);
  }

  async expectFetchButtonDisabledWhenNoUser(): Promise<void> {
    await expect(this.fetchMetricsButton).toBeDisabled();
  }
}
