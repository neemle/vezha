import { type Page, type Locator, expect } from '@playwright/test';

export class LicenseManagementPage {
  readonly page: Page;
  readonly heading: Locator;
  readonly userCards: Locator;
  readonly emptyState: Locator;
  readonly loadingSpinner: Locator;

  constructor(page: Page) {
    this.page = page;
    this.heading = page.getByRole('heading', { name: 'Clusters & Licenses' });
    this.userCards = page.locator('.cluster-row');
    this.emptyState = page.locator('app-empty-state');
    this.loadingSpinner = page.locator('app-loading-spinner');
  }

  async goto(): Promise<void> {
    await this.page.goto('/admin');
  }

  async expectVisible(): Promise<void> {
    await expect(this.heading).toBeVisible();
  }

  async expectUserCard(name: string): Promise<void> {
    await expect(this.page.locator('.cluster-row', { hasText: name })).toBeVisible();
  }

  async selectLicenseLevel(userName: string, level: string): Promise<void> {
    const row = this.page.locator('.cluster-row', { hasText: userName }).first();
    await row.click();
    await this.page.getByRole('button', { name: 'Issue' }).first().click();
    await this.page.locator('.ant-modal-body nz-select').first().click();
    await this.page.getByRole('option', { name: level }).click();
    await this.page.getByRole('button', { name: 'Issue' }).last().click();
  }

  async selectIpPolicy(userName: string, policy: string): Promise<void> {
    const row = this.page.locator('.cluster-row', { hasText: userName }).first();
    await row.click();
    await this.page.getByRole('button', { name: policy }).first().click();
  }

  async togglePause(userName: string): Promise<void> {
    const row = this.page.locator('.cluster-row', { hasText: userName }).first();
    await row.click();
    await this.page.getByRole('button', { name: 'Pause' }).first().click();
  }

  async expectLicenseChip(userName: string, level: string): Promise<void> {
    const row = this.page.locator('.cluster-row', { hasText: userName }).first();
    await row.click();
    await expect(this.page.getByText(level)).toBeVisible();
  }

  async expectPausedChip(userName: string): Promise<void> {
    const row = this.page.locator('.cluster-row', { hasText: userName }).first();
    await row.click();
    await expect(this.page.getByText('Paused')).toBeVisible();
  }

  async expectSnackbar(text: string): Promise<void> {
    await expect(this.page.locator('.ant-message-notice-content', { hasText: text })).toBeVisible();
  }
}

export class GeoBlocksPage {
  readonly page: Page;
  readonly heading: Locator;
  readonly userSelect: Locator;
  readonly createFormCard: Locator;
  readonly levelSelect: Locator;
  readonly codeInput: Locator;
  readonly addBlockButton: Locator;
  readonly blocksTable: Locator;
  readonly blocksTableRows: Locator;
  readonly emptyState: Locator;
  readonly loadingSpinner: Locator;

  constructor(page: Page) {
    this.page = page;
    this.heading = page.getByRole('heading', { name: 'Geo Blocks' });
    this.userSelect = page.locator('.controls-card nz-select');
    this.createFormCard = page.locator('.create-form-card');
    this.levelSelect = page.locator('.create-form-card nz-select[name="level"]');
    this.codeInput = page.locator('.create-form-card input[name="code"]');
    this.addBlockButton = page.getByRole('button', { name: 'Add Block' });
    this.blocksTable = page.locator('.blocks-table');
    this.blocksTableRows = page.locator('.blocks-table tbody tr');
    this.emptyState = page.locator('app-empty-state');
    this.loadingSpinner = page.locator('app-loading-spinner');
  }

  async goto(): Promise<void> {
    await this.page.goto('/admin/geo-blocks');
  }

  async expectVisible(): Promise<void> {
    await expect(this.heading).toBeVisible();
  }

  async selectUser(name: string): Promise<void> {
    await this.userSelect.click();
    await this.page.locator('.cdk-overlay-container .ant-select-item-option-content', { hasText: name }).first().click();
  }

  async fillBlockForm(level: string, code: string): Promise<void> {
    await this.levelSelect.click();
    await this.page.locator('.cdk-overlay-container .ant-select-item-option-content', { hasText: level }).first().click();
    await this.codeInput.fill(code);
  }

  async submitBlockForm(): Promise<void> {
    await this.addBlockButton.click();
  }

  async expectBlockRow(code: string): Promise<void> {
    await expect(
      this.page.locator('.blocks-table tbody tr td:nth-child(2)', {
        hasText: new RegExp(`^${code}$`),
      }),
    ).toBeVisible();
  }

  async expectBlockRowNotVisible(code: string): Promise<void> {
    await expect(
      this.page.locator('.blocks-table tbody tr td:nth-child(2)', {
        hasText: new RegExp(`^${code}$`),
      }),
    ).not.toBeVisible();
  }

  async deleteBlock(code: string): Promise<void> {
    const row = this.page.locator('.blocks-table tbody tr').filter({
      has: this.page.locator('td:nth-child(2)', {
        hasText: new RegExp(`^${code}$`),
      }),
    });
    await row.getByRole('button').click();
  }

  async confirmDelete(): Promise<void> {
    await this.page.locator('.cdk-overlay-container .ant-modal-confirm-btns .ant-btn-dangerous').first().click();
  }

  async expectEmptyState(): Promise<void> {
    await expect(this.emptyState).toBeVisible();
    await expect(this.page.getByText('No geo blocks')).toBeVisible();
  }

  async expectSnackbar(text: string): Promise<void> {
    await expect(this.page.locator('.ant-message-notice-content', { hasText: text })).toBeVisible();
  }
}
