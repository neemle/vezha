import { Component, input, output } from '@angular/core';
import { NzPaginationModule } from 'ng-zorro-antd/pagination';

export interface PageEvent {
  pageIndex: number;
  pageSize: number;
}

@Component({
  selector: 'app-paginator',
  standalone: true,
  imports: [NzPaginationModule],
  templateUrl: './paginator.component.html',
  styleUrl: './paginator.component.scss',
})
export class PaginatorComponent {
  readonly totalItems = input(0);
  readonly pageSize = input(50);
  readonly pageIndex = input(0);
  readonly pageSizeOptions = input([10, 25, 50, 100]);
  readonly pageChange = output<PageEvent>();

  onPageIndex(index: number): void {
    this.pageChange.emit({
      pageIndex: index - 1,
      pageSize: this.pageSize(),
    });
  }

  onPageSize(size: number): void {
    this.pageChange.emit({
      pageIndex: 0,
      pageSize: size,
    });
  }
}
