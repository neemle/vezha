import { Component, input, output } from '@angular/core';
import { MatPaginatorModule, PageEvent } from '@angular/material/paginator';

@Component({
  selector: 'app-paginator',
  standalone: true,
  imports: [MatPaginatorModule],
  template: `
    <mat-paginator
      [length]="totalItems()"
      [pageSize]="pageSize()"
      [pageIndex]="pageIndex()"
      [pageSizeOptions]="pageSizeOptions()"
      (page)="onPage($event)"
      showFirstLastButtons />
  `,
})
export class PaginatorComponent {
  readonly totalItems = input(0);
  readonly pageSize = input(50);
  readonly pageIndex = input(0);
  readonly pageSizeOptions = input([10, 25, 50, 100]);
  readonly pageChange = output<PageEvent>();

  onPage(event: PageEvent): void {
    this.pageChange.emit(event);
  }
}
