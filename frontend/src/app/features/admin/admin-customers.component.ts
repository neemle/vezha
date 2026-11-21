import {
  Component, inject, signal, OnInit, OnDestroy,
} from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Subject } from 'rxjs';
import { debounceTime, distinctUntilChanged, takeUntil } from 'rxjs/operators';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzTableModule } from 'ng-zorro-antd/table';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzInputModule } from 'ng-zorro-antd/input';
import { NzDatePickerModule } from 'ng-zorro-antd/date-picker';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzSwitchModule } from 'ng-zorro-antd/switch';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzModalModule, NzModalService } from 'ng-zorro-antd/modal';
import { NzTableSortOrder } from 'ng-zorro-antd/table';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { HttpErrorResponse } from '@angular/common/http';
import { RouterLink } from '@angular/router';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
import { PaginatorComponent, PageEvent } from '../../shared/components';
import { RelativeTimePipe } from '../../shared/pipes';
import { PlatformAdminService } from '../../core/api/platform-admin.service';
import { CustomerRow } from '../../core/models/platform-admin.model';
import { escapeHtml } from '../../core/utils/escape-html';

@Component({
  selector: 'app-admin-customers',
  standalone: true,
  imports: [
    FormsModule,
    RouterLink,
    NzCardModule,
    NzTableModule,
    NzIconModule,
    NzInputModule,
    NzDatePickerModule,
    NzTagModule,
    NzSwitchModule,
    NzButtonModule,
    NzModalModule,
    TranslateModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    PaginatorComponent,
    RelativeTimePipe,
  ],
  templateUrl: './admin-customers.component.html',
  styleUrl: './admin-customers.component.scss',
})
export class AdminCustomersComponent implements OnInit, OnDestroy {
  private readonly adminService = inject(PlatformAdminService);
  private readonly modal = inject(NzModalService);
  private readonly translate = inject(TranslateService);
  private readonly destroy$ = new Subject<void>();
  private readonly searchSubject$ = new Subject<string>();

  readonly items = signal<CustomerRow[]>([]);
  readonly totalItems = signal(0);
  readonly pageSize = signal(50);
  readonly pageIndex = signal(0);
  readonly loading = signal(false);
  readonly errorMessage = signal('');
  readonly searchTerm = signal('');
  readonly dateRange = signal<Date[] | null>(null);
  readonly sortKey = signal('createdAt');
  readonly sortDirection = signal<string>('descend');
  readonly showDeleted = signal(false);

  ngOnInit(): void {
    this.searchSubject$
      .pipe(debounceTime(300), distinctUntilChanged(), takeUntil(this.destroy$))
      .subscribe((term) => {
        this.searchTerm.set(term);
        this.pageIndex.set(0);
        this.loadCustomers();
      });
    this.loadCustomers();
  }

  ngOnDestroy(): void {
    this.destroy$.next();
    this.destroy$.complete();
  }

  onSearchInput(value: string): void {
    this.searchSubject$.next(value);
  }

  onPageChange(event: PageEvent): void {
    this.pageIndex.set(event.pageIndex);
    this.pageSize.set(event.pageSize);
    this.loadCustomers();
  }

  onDateRangeChange(range: Date[] | null): void {
    this.dateRange.set(range);
    this.pageIndex.set(0);
    this.loadCustomers();
  }

  onSortChange(key: string, order: NzTableSortOrder): void {
    this.sortKey.set(key);
    this.sortDirection.set(order || 'descend');
    this.pageIndex.set(0);
    this.loadCustomers();
  }

  private toSortOrder(): string | undefined {
    const dir = this.sortDirection();
    if (dir === 'ascend') return 'ASC';
    if (dir === 'descend') return 'DESC';
    return undefined;
  }

  toggleRole(row: CustomerRow): void {
    const newRole = row.isPlatformAdmin ? 'Customer' : 'Admin';
    const currentRole = row.isPlatformAdmin ? 'Admin' : 'Customer';

    this.modal.confirm({
      nzTitle: 'Change User Role',
      nzContent: `Change <b>${escapeHtml(row.email)}</b> from `
        + `<b>${currentRole}</b> to <b>${newRole}</b>?`,
      nzOkText: `Yes, make ${newRole}`,
      nzOkDanger: row.isPlatformAdmin,
      nzCancelText: 'Cancel',
      nzOnOk: () => this.executeRoleChange(row),
    });
  }

  private executeRoleChange(row: CustomerRow): void {
    this.adminService
      .updateUserRole(row.id, !row.isPlatformAdmin)
      .subscribe({
        next: () => this.loadCustomers(),
        error: (err: unknown) => {
          if (err instanceof HttpErrorResponse) {
            this.errorMessage.set(
              `Failed to update role: `
              + `${err.error?.message || err.statusText}`,
            );
          } else {
            this.errorMessage.set('Failed to update role.');
          }
        },
      });
  }

  onShowDeletedChange(value: boolean): void {
    this.showDeleted.set(value);
    this.pageIndex.set(0);
    this.loadCustomers();
  }

  toggleBlock(row: CustomerRow): void {
    if (row.blockedAt) {
      this.modal.confirm({
        nzTitle: this.translate.instant('admin.unblockUser'),
        nzContent: this.translate.instant('admin.unblockConfirm', {
          email: escapeHtml(row.email),
        }),
        nzOkText: this.translate.instant('admin.unblockUser'),
        nzCancelText: this.translate.instant('common.cancel'),
        nzOnOk: () => this.executeUnblock(row),
      });
    } else {
      this.modal.confirm({
        nzTitle: this.translate.instant('admin.blockUser'),
        nzContent: this.translate.instant('admin.blockConfirm', {
          email: escapeHtml(row.email),
        }),
        nzOkText: this.translate.instant('admin.blockUser'),
        nzOkDanger: true,
        nzCancelText: this.translate.instant('common.cancel'),
        nzOnOk: () => this.executeBlock(row),
      });
    }
  }

  confirmDelete(row: CustomerRow): void {
    this.modal.confirm({
      nzTitle: this.translate.instant('admin.deleteUser'),
      nzContent: this.translate.instant('admin.deleteConfirm', {
        email: escapeHtml(row.email),
      }),
      nzOkText: this.translate.instant('admin.deleteUser'),
      nzOkDanger: true,
      nzCancelText: this.translate.instant('common.cancel'),
      nzOnOk: () => this.executeDelete(row),
    });
  }

  private executeBlock(row: CustomerRow): void {
    this.adminService.blockCustomer(row.id).subscribe({
      next: () => this.loadCustomers(),
      error: (err: unknown) => this.handleActionError(err, 'block'),
    });
  }

  private executeUnblock(row: CustomerRow): void {
    this.adminService.unblockCustomer(row.id).subscribe({
      next: () => this.loadCustomers(),
      error: (err: unknown) => this.handleActionError(err, 'unblock'),
    });
  }

  private executeDelete(row: CustomerRow): void {
    this.adminService.deleteCustomer(row.id).subscribe({
      next: () => this.loadCustomers(),
      error: (err: unknown) => this.handleActionError(err, 'delete'),
    });
  }

  private handleActionError(err: unknown, verb: string): void {
    if (err instanceof HttpErrorResponse) {
      this.errorMessage.set(
        `Failed to ${verb} customer: `
        + `${err.error?.message || err.statusText}`,
      );
    } else {
      this.errorMessage.set(`Failed to ${verb} customer.`);
    }
  }

  private loadCustomers(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    const range = this.dateRange();
    const from = range?.[0]?.toISOString();
    const to = range?.[1]?.toISOString();

    this.adminService
      .getCustomers({
        page: this.pageIndex() + 1,
        pageSize: this.pageSize(),
        search: this.searchTerm() || undefined,
        sortField: this.sortKey(),
        sortOrder: this.toSortOrder(),
        from,
        to,
        includeDeleted: this.showDeleted(),
      })
      .subscribe({
        next: (result) => {
          this.items.set(result.items);
          this.totalItems.set(result.total);
          this.loading.set(false);
        },
        error: (err: unknown) => {
          this.loading.set(false);
          if (err instanceof HttpErrorResponse) {
            this.errorMessage.set(
              `Failed to load customers: ${err.statusText}`,
            );
          } else {
            this.errorMessage.set('Failed to load customers.');
          }
        },
      });
  }
}
