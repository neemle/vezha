import { type Page, type Locator, expect } from '@playwright/test';

export class AlertRulesPage {
  readonly page: Page;
  readonly heading: Locator;
  readonly newRuleButton: Locator;
  readonly ruleCards: Locator;
  readonly emptyState: Locator;
  readonly loadingSpinner: Locator;

  // Create form
  readonly createFormCard: Locator;
  readonly clusterSelect: Locator;
  readonly metricKeySelect: Locator;
  readonly comparatorSelect: Locator;
  readonly warnCheckbox: Locator;
  readonly warnThresholdInput: Locator;
  readonly critCheckbox: Locator;
  readonly critThresholdInput: Locator;
  readonly cooldownInput: Locator;
  readonly createSubmitButton: Locator;
  readonly cancelButton: Locator;

  constructor(page: Page) {
    this.page = page;
    this.heading = page.locator('.page-header h1');
    this.newRuleButton = page.getByRole('button', { name: 'New Rule' });
    this.ruleCards = page.locator('.rule-card');
    this.emptyState = page.locator('app-empty-state');
    this.loadingSpinner = page.locator('app-loading-spinner');

    this.createFormCard = page.locator('.create-form-card');
    this.clusterSelect = page.locator('.create-form-card nz-select[name="clusterId"]');
    this.metricKeySelect = page.locator('.create-form-card nz-select[name="metricKey"]');
    this.comparatorSelect = page.locator('.create-form-card nz-select[name="comparator"]');
    this.warnCheckbox = page.locator('.create-form-card label[nz-checkbox][name="warnEnabled"]');
    this.warnThresholdInput = page.locator('.create-form-card input[name="warnThreshold"]');
    this.critCheckbox = page.locator('.create-form-card label[nz-checkbox][name="critEnabled"]');
    this.critThresholdInput = page.locator('.create-form-card input[name="critThreshold"]');
    this.cooldownInput = page.locator('.create-form-card input[name="cooldownSeconds"]');
    this.createSubmitButton = page.locator('.create-form-card button[type="submit"]');
    this.cancelButton = page.locator('.create-form-card button', { hasText: 'Cancel' });
  }

  async goto(): Promise<void> {
    await this.page.goto('/alert-rules');
  }

  async expectVisible(): Promise<void> {
    await expect(this.heading).toBeVisible();
  }

  async openCreateForm(): Promise<void> {
    await this.newRuleButton.click();
    await expect(this.createFormCard).toBeVisible();
  }

  async fillCreateForm(
    clusterName: string,
    metricKey: string,
    comparator: string,
    options?: {
      warnEnabled?: boolean;
      warnThreshold?: number;
      critEnabled?: boolean;
      critThreshold?: number;
      cooldown?: number;
    },
  ): Promise<void> {
    await this.clusterSelect.click();
    await this.page
      .locator('.cdk-overlay-container .ant-select-item-option-content', { hasText: clusterName })
      .first()
      .click();

    await this.metricKeySelect.click();
    await this.page
      .locator('.cdk-overlay-container .ant-select-item-option-content', { hasText: metricKey })
      .first()
      .click();

    await this.comparatorSelect.click();
    await this.page
      .locator('.cdk-overlay-container .ant-select-item-option-content', { hasText: comparator })
      .first()
      .click();

    if (options?.warnEnabled) {
      await this.warnCheckbox.click();
      if (options.warnThreshold !== undefined) {
        await this.warnThresholdInput.fill(options.warnThreshold.toString());
      }
    }

    if (options?.critEnabled) {
      await this.critCheckbox.click();
      if (options.critThreshold !== undefined) {
        await this.critThresholdInput.fill(options.critThreshold.toString());
      }
    }

    if (options?.cooldown !== undefined) {
      await this.cooldownInput.clear();
      await this.cooldownInput.fill(options.cooldown.toString());
    }
  }

  async submitCreateForm(): Promise<void> {
    await this.createSubmitButton.click();
  }

  async expectRuleCard(metricKey: string): Promise<void> {
    await expect(this.page.locator('.rule-card', { hasText: metricKey })).toBeVisible();
  }

  async expectRuleCardNotVisible(metricKey: string): Promise<void> {
    await expect(this.page.locator('.rule-card', { hasText: metricKey })).not.toBeVisible();
  }

  async deleteRule(metricKey: string): Promise<void> {
    const card = this.page.locator('.rule-card', { hasText: metricKey });
    await card.getByRole('button', { name: 'Delete' }).click();
  }

  async confirmDelete(): Promise<void> {
    await this.page.getByRole('dialog').getByRole('button', { name: 'Delete' }).click();
  }

  async cancelDelete(): Promise<void> {
    await this.page.getByRole('dialog').getByRole('button', { name: 'Cancel' }).click();
  }

  async expectSnackbar(text: string): Promise<void> {
    await expect(this.page.locator('.ant-message-notice-content', { hasText: text })).toBeVisible();
  }
}
