import { type Page, type Locator, expect } from '@playwright/test';

export class ServersPage {
  readonly page: Page;
  readonly heading: Locator;
  readonly generateJoinOtpButton: Locator;
  readonly serverCards: Locator;
  readonly emptyState: Locator;
  readonly loadingSpinner: Locator;
  readonly otpCard: Locator;
  readonly otpDisplay: Locator;
  readonly otpDismissButton: Locator;

  constructor(page: Page) {
    this.page = page;
    this.heading = page.locator('.page-header h1');
    this.generateJoinOtpButton = page.getByRole('button', { name: 'Generate Join OTP' });
    this.serverCards = page.locator('.server-card, .data-table tbody tr.clickable-row');
    this.emptyState = page.locator('app-empty-state');
    this.loadingSpinner = page.locator('app-loading-spinner');
    this.otpCard = page.locator('.otp-card');
    this.otpDisplay = page.locator('.otp-display');
    this.otpDismissButton = page.locator('.otp-card').getByRole('button', { name: 'Dismiss' });
  }

  async goto(clusterId: string): Promise<void> {
    await this.page.goto(`/servers/cluster/${clusterId}`);
  }

  async expectVisible(): Promise<void> {
    await expect(this.heading).toBeVisible();
  }

  async expectEmptyState(): Promise<void> {
    await expect(this.emptyState).toBeVisible();
    await expect(this.page.getByText('No servers')).toBeVisible();
  }

  async clickGenerateJoinOtp(): Promise<void> {
    await this.generateJoinOtpButton.click();
  }

  async expectOtpCard(): Promise<void> {
    await expect(this.otpCard).toBeVisible();
    await expect(this.otpDisplay).toBeVisible();
  }

  async dismissOtp(): Promise<void> {
    await this.otpDismissButton.click();
    await expect(this.otpCard).not.toBeVisible();
  }

  async clickServerCard(name: string): Promise<void> {
    await this.page.locator('.server-card, .data-table tbody tr.clickable-row', { hasText: name }).first().click();
  }

  async clickReconnectOtp(serverName: string): Promise<void> {
    const row = this.page.locator('.server-card, .data-table tbody tr.clickable-row', { hasText: serverName }).first();
    await row.locator('td').last().locator('button').first().click();
    await this.page.getByRole('menuitem', { name: 'Reconnect OTP' }).click();
  }

  async clickLiveView(serverName: string): Promise<void> {
    const row = this.page.locator('.server-card, .data-table tbody tr.clickable-row', { hasText: serverName }).first();
    await row.locator('td').last().locator('button').first().click();
    await this.page.getByRole('menuitem', { name: 'Live View' }).click();
  }

  async expectSnackbar(text: string): Promise<void> {
    await expect(this.page.locator('.ant-message-notice-content', { hasText: text })).toBeVisible();
  }
}

export class ServerDetailPage {
  readonly page: Page;
  readonly heading: Locator;
  readonly detailCard: Locator;
  readonly liveViewButton: Locator;
  readonly backButton: Locator;
  readonly loadingSpinner: Locator;
  readonly errorMessage: Locator;

  constructor(page: Page) {
    this.page = page;
    this.heading = page.locator('.page-header h1');
    this.detailCard = page.locator('.detail-card');
    this.liveViewButton = page.getByRole('button', { name: 'Live View' });
    this.backButton = page.getByRole('button', { name: 'Back to Servers' });
    this.loadingSpinner = page.locator('app-loading-spinner');
    this.errorMessage = page.locator('.error-message');
  }

  async goto(serverId: string): Promise<void> {
    await this.page.goto(`/servers/${serverId}`);
  }

  async expectVisible(): Promise<void> {
    await expect(this.detailCard).toBeVisible();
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

  async expectIngestMode(mode: string): Promise<void> {
    await expect(this.page.getByText(`Ingest: ${mode}`)).toBeVisible();
  }
}
