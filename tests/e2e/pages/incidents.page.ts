import { type Page, type Locator, expect } from '@playwright/test';

export class IncidentsPage {
  readonly page: Page;
  readonly heading: Locator;
  readonly incidentCards: Locator;
  readonly emptyState: Locator;
  readonly loadingSpinner: Locator;

  constructor(page: Page) {
    this.page = page;
    this.heading = page.getByRole('heading', { name: 'Incidents' });
    this.incidentCards = page.locator('.incident-card');
    this.emptyState = page.locator('app-empty-state');
    this.loadingSpinner = page.locator('app-loading-spinner');
  }

  async goto(clusterId: string): Promise<void> {
    await this.page.goto(`/incidents/cluster/${clusterId}`);
  }

  async expectVisible(): Promise<void> {
    await expect(this.heading).toBeVisible();
  }

  async expectEmptyState(): Promise<void> {
    await expect(this.emptyState).toBeVisible();
    await expect(this.page.getByText('No incidents')).toBeVisible();
  }

  async expectIncidentCard(type: string): Promise<void> {
    await expect(this.page.locator('.incident-card', { hasText: type })).toBeVisible();
  }

  async clickIncidentCard(type: string): Promise<void> {
    await this.page.locator('.incident-card', { hasText: type }).click();
  }

  async expectActiveIncident(type: string): Promise<void> {
    const card = this.page.locator('.incident-card', { hasText: type });
    await expect(card.locator('.active-chip, mat-chip:has-text("Active")')).toBeVisible();
  }

  async expectSeverityChip(type: string, severity: string): Promise<void> {
    const card = this.page.locator('.incident-card', { hasText: type });
    await expect(card.getByText(severity)).toBeVisible();
  }
}

export class IncidentDetailPage {
  readonly page: Page;
  readonly heading: Locator;
  readonly detailCard: Locator;
  readonly eventsCard: Locator;
  readonly eventsList: Locator;
  readonly loadingSpinner: Locator;
  readonly errorMessage: Locator;
  readonly severityChips: Locator;

  constructor(page: Page) {
    this.page = page;
    this.heading = page.locator('.page-header h1');
    this.detailCard = page.locator('.detail-card');
    this.eventsCard = page.locator('.events-card');
    this.eventsList = page.locator('mat-list');
    this.loadingSpinner = page.locator('app-loading-spinner');
    this.errorMessage = page.locator('.error-message');
    this.severityChips = page.locator('mat-chip-set mat-chip');
  }

  async goto(incidentId: string): Promise<void> {
    await this.page.goto(`/incidents/${incidentId}`);
  }

  async expectVisible(): Promise<void> {
    await expect(this.detailCard).toBeVisible();
  }

  async expectDetailValue(label: string, value: string): Promise<void> {
    const detailItem = this.page.locator('.detail-item', { hasText: label });
    await expect(detailItem.locator('.detail-value')).toContainText(value);
  }

  async expectEventsTimeline(): Promise<void> {
    await expect(this.eventsCard).toBeVisible();
  }

  async expectEventEntry(eventType: string): Promise<void> {
    await expect(this.page.locator('mat-list-item', { hasText: eventType })).toBeVisible();
  }

  async expectSeverity(severity: string): Promise<void> {
    await expect(this.page.getByText(severity).first()).toBeVisible();
  }

  async expectStatus(status: string): Promise<void> {
    await expect(this.page.getByText(status).first()).toBeVisible();
  }
}
