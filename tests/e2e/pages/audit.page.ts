import { type Page, type Locator, expect } from '@playwright/test';

export class AuditPage {
  readonly page: Page;
  readonly heading: Locator;
  readonly table: Locator;
  readonly tableRows: Locator;
  readonly headerCells: Locator;
  readonly emptyState: Locator;
  readonly loadingSpinner: Locator;
  readonly paginator: Locator;

  constructor(page: Page) {
    this.page = page;
    this.heading = page.getByRole('heading', { name: 'Audit Log' });
    this.table = page.locator('.audit-table');
    this.tableRows = page.locator('.audit-table tr[mat-row]');
    this.headerCells = page.locator('.audit-table th');
    this.emptyState = page.locator('app-empty-state');
    this.loadingSpinner = page.locator('app-loading-spinner');
    this.paginator = page.locator('app-paginator');
  }

  async goto(clusterId: string): Promise<void> {
    await this.page.goto(`/audit/cluster/${clusterId}`);
  }

  async expectVisible(): Promise<void> {
    await expect(this.heading).toBeVisible();
  }

  async expectEmptyState(): Promise<void> {
    await expect(this.emptyState).toBeVisible();
    await expect(this.page.getByText('No audit entries')).toBeVisible();
  }

  async expectTableVisible(): Promise<void> {
    await expect(this.table).toBeVisible();
  }

  async expectColumns(columnNames: string[]): Promise<void> {
    for (const name of columnNames) {
      await expect(this.page.locator('th', { hasText: name })).toBeVisible();
    }
  }

  async expectRowCount(count: number): Promise<void> {
    await expect(this.tableRows).toHaveCount(count);
  }

  async expectPaginator(): Promise<void> {
    await expect(this.paginator).toBeVisible();
  }

  async clickNextPage(): Promise<void> {
    await this.paginator.getByRole('button', { name: /next/i }).click();
  }

  async clickPreviousPage(): Promise<void> {
    await this.paginator.getByRole('button', { name: /previous/i }).click();
  }
}
