import { type Page, type Locator, expect } from '@playwright/test';

export class NotificationsPage {
  readonly page: Page;
  readonly heading: Locator;
  readonly addChannelButton: Locator;
  readonly linkTelegramButton: Locator;
  readonly channelCards: Locator;
  readonly emptyState: Locator;
  readonly loadingSpinner: Locator;

  // Telegram link card
  readonly telegramCard: Locator;
  readonly telegramCommand: Locator;
  readonly telegramDismissButton: Locator;

  // Create form
  readonly createFormCard: Locator;
  readonly channelTypeSelect: Locator;
  readonly configInput: Locator;
  readonly createSubmitButton: Locator;
  readonly cancelButton: Locator;

  constructor(page: Page) {
    this.page = page;
    this.heading = page.locator('.page-header h1');
    this.addChannelButton = page.getByRole('button', { name: 'Add Channel' });
    this.linkTelegramButton = page.getByRole('button', { name: 'Link Telegram' });
    this.channelCards = page.locator('.channel-card');
    this.emptyState = page.locator('app-empty-state');
    this.loadingSpinner = page.locator('app-loading-spinner');

    this.telegramCard = page.locator('.telegram-card');
    this.telegramCommand = page.locator('.telegram-command');
    this.telegramDismissButton = page.locator('.telegram-card').getByRole('button', { name: 'Dismiss' });

    this.createFormCard = page.locator('.create-form-card');
    this.channelTypeSelect = page.locator('.create-form-card nz-select[name="type"]');
    this.configInput = page.locator('.create-form-card textarea[name="config"]');
    this.createSubmitButton = page.locator('.create-form-card button[type="submit"]');
    this.cancelButton = page.locator('.create-form-card button', { hasText: 'Cancel' });
  }

  async goto(): Promise<void> {
    await this.page.goto('/notifications');
  }

  async expectVisible(): Promise<void> {
    await expect(this.heading).toBeVisible();
  }

  async openCreateForm(): Promise<void> {
    await this.addChannelButton.click();
    await expect(this.createFormCard).toBeVisible();
  }

  async fillCreateForm(type: string, config?: string): Promise<void> {
    await this.channelTypeSelect.click();
    await this.page
      .locator('.cdk-overlay-container .ant-select-item-option-content', { hasText: type })
      .first()
      .click();

    if (config) {
      await this.configInput.fill(config);
    }
  }

  async submitCreateForm(): Promise<void> {
    await this.createSubmitButton.click();
  }

  async expectChannelCard(type: string): Promise<void> {
    await expect(this.page.locator('.channel-card', { hasText: type })).toBeVisible();
  }

  async expectChannelCardNotVisible(type: string): Promise<void> {
    await expect(this.page.locator('.channel-card', { hasText: type })).not.toBeVisible();
  }

  async deleteChannel(type: string): Promise<void> {
    const card = this.page.locator('.channel-card', { hasText: type });
    await card.getByRole('button', { name: 'Delete' }).click();
  }

  async confirmDelete(): Promise<void> {
    await this.page.getByRole('dialog').getByRole('button', { name: 'Delete' }).click();
  }

  async cancelDelete(): Promise<void> {
    await this.page.getByRole('dialog').getByRole('button', { name: 'Cancel' }).click();
  }

  async clickLinkTelegram(): Promise<void> {
    await this.linkTelegramButton.click();
  }

  async expectTelegramCard(): Promise<void> {
    await expect(this.telegramCard).toBeVisible();
    await expect(this.telegramCommand).toBeVisible();
  }

  async dismissTelegramCard(): Promise<void> {
    await this.telegramDismissButton.click();
    await expect(this.telegramCard).not.toBeVisible();
  }

  async expectSnackbar(text: string): Promise<void> {
    await expect(this.page.locator('.ant-message-notice-content', { hasText: text })).toBeVisible();
  }
}
