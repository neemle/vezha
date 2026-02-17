import { type Page, type Locator, expect } from '@playwright/test';

export class LicenseManagementPage {
  readonly page: Page;
  readonly heading: Locator;
  readonly userCards: Locator;
  readonly emptyState: Locator;
  readonly loadingSpinner: Locator;

  constructor(page: Page) {
    this.page = page;
    this.heading = page.getByRole('heading', { name: 'License Management' });
    this.userCards = page.locator('.user-card');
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
    await expect(this.page.locator('.user-card', { hasText: name })).toBeVisible();
  }

  async selectLicenseLevel(userName: string, level: string): Promise<void> {
    const card = this.page.locator('.user-card', { hasText: userName });
    const licenseSection = card.locator('.admin-actions').locator('h4', { hasText: 'Update License' });
    const actionRow = licenseSection.locator('~ .action-row').first();
    await actionRow.locator('mat-select').click();
    await this.page.getByRole('option', { name: level }).click();
    await actionRow.getByRole('button', { name: 'Update' }).click();
  }

  async selectIpPolicy(userName: string, policy: string): Promise<void> {
    const card = this.page.locator('.user-card', { hasText: userName });
    const policySection = card.locator('.admin-actions').locator('h4', { hasText: 'IP Mismatch Policy' });
    const actionRow = policySection.locator('~ .action-row').first();
    await actionRow.locator('mat-select').click();
    await this.page.getByRole('option', { name: policy }).click();
    await actionRow.getByRole('button', { name: 'Update' }).click();
  }

  async togglePause(userName: string): Promise<void> {
    const card = this.page.locator('.user-card', { hasText: userName });
    await card.locator('mat-slide-toggle').click();
  }

  async expectLicenseChip(userName: string, level: string): Promise<void> {
    const card = this.page.locator('.user-card', { hasText: userName });
    await expect(card.getByText(level)).toBeVisible();
  }

  async expectPausedChip(userName: string): Promise<void> {
    const card = this.page.locator('.user-card', { hasText: userName });
    await expect(card.getByText('Paused')).toBeVisible();
  }

  async expectSnackbar(text: string): Promise<void> {
    await expect(this.page.locator('mat-snack-bar-container', { hasText: text })).toBeVisible();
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
    this.userSelect = page.locator('.controls-card mat-select');
    this.createFormCard = page.locator('.create-form-card');
    this.levelSelect = page.locator('.create-form-card mat-select[name="level"]');
    this.codeInput = page.locator('.create-form-card input[name="code"]');
    this.addBlockButton = page.getByRole('button', { name: 'Add Block' });
    this.blocksTable = page.locator('.blocks-table');
    this.blocksTableRows = page.locator('.blocks-table tr[mat-row]');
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
    await this.page.getByRole('option', { name }).click();
  }

  async fillBlockForm(level: string, code: string): Promise<void> {
    await this.levelSelect.click();
    await this.page.getByRole('option', { name: level }).click();
    await this.codeInput.fill(code);
  }

  async submitBlockForm(): Promise<void> {
    await this.addBlockButton.click();
  }

  async expectBlockRow(code: string): Promise<void> {
    await expect(this.page.locator('.blocks-table td', { hasText: code })).toBeVisible();
  }

  async expectBlockRowNotVisible(code: string): Promise<void> {
    await expect(this.page.locator('.blocks-table td', { hasText: code })).not.toBeVisible();
  }

  async deleteBlock(code: string): Promise<void> {
    const row = this.page.locator('.blocks-table tr', { hasText: code });
    await row.getByRole('button').click();
  }

  async confirmDelete(): Promise<void> {
    await this.page.getByRole('button', { name: 'Delete' }).last().click();
  }

  async expectEmptyState(): Promise<void> {
    await expect(this.emptyState).toBeVisible();
    await expect(this.page.getByText('No geo blocks')).toBeVisible();
  }

  async expectSnackbar(text: string): Promise<void> {
    await expect(this.page.locator('mat-snack-bar-container', { hasText: text })).toBeVisible();
  }
}
