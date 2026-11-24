import {
  Component, inject, signal, computed, OnInit, OnDestroy,
} from '@angular/core';
import { ActivatedRoute, RouterLink } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { Subject, Subscription, takeUntil } from 'rxjs';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzInputModule } from 'ng-zorro-antd/input';
import { NzTableModule, NzTableSortOrder } from 'ng-zorro-antd/table';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzSwitchModule } from 'ng-zorro-antd/switch';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzTooltipModule } from 'ng-zorro-antd/tooltip';
import { NzModalModule, NzModalService } from 'ng-zorro-antd/modal';
import { NzMessageService } from 'ng-zorro-antd/message';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
import { PaginatorComponent, PageEvent } from '../../shared/components';
import { PlatformAdminService } from '../../core/api/platform-admin.service';
import {
  AdminServerRow,
  AdminServerSortKey,
  AdminServerSortOrder,
  ServerDiskUsage,
} from '../../core/models/platform-admin.model';

@Component({
  selector: 'app-admin-servers',
  standalone: true,
  imports: [
    FormsModule,
    RouterLink,
    NzCardModule,
    NzIconModule,
    NzInputModule,
    NzTableModule,
    NzTagModule,
    NzSwitchModule,
    NzButtonModule,
    NzTooltipModule,
    NzModalModule,
    TranslateModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    PaginatorComponent,
  ],
  templateUrl: './admin-servers.component.html',
  styleUrl: './admin-servers.component.scss',
})
export class AdminServersComponent implements OnInit, OnDestroy {
  private readonly adminService = inject(PlatformAdminService);
  private readonly route = inject(ActivatedRoute);
  private readonly modal = inject(NzModalService);
  private readonly message = inject(NzMessageService);
  private readonly translate = inject(TranslateService);
  private readonly destroy$ = new Subject<void>();

  readonly servers = signal<AdminServerRow[]>([]);
  readonly diskUsageMap = signal<Map<string, ServerDiskUsage>>(new Map());
  readonly loading = signal(false);
  readonly errorMessage = signal('');
  readonly searchTerm = signal('');
  readonly ownerId = signal<string | null>(null);
  readonly clusterId = signal<string | null>(null);
  readonly pageIndex = signal(0);
  readonly pageSize = signal(50);
  /** Server-driven sort (`sort=`/`order=`); `null` = no sort, the backend default (by name). Not persisted. */
  readonly sortKey = signal<AdminServerSortKey | null>(null);
  readonly sortDirection = signal<AdminServerSortOrder>('asc');
  private loadSub: Subscription | null = null;

  readonly filteredServers = computed(() => {
    const term = this.searchTerm().toLowerCase().trim();
    if (!term) return this.servers();
    return this.servers().filter((s) =>
      (s.alias ?? s.name).toLowerCase().includes(term)
      || s.clusterName.toLowerCase().includes(term)
      || s.ownerEmail.toLowerCase().includes(term),
    );
  });

  readonly pagedServers = computed(() => {
    const all = this.filteredServers();
    const start = this.pageIndex() * this.pageSize();
    return all.slice(start, start + this.pageSize());
  });

  readonly title = computed(() => {
    const servers = this.servers();
    const oid = this.ownerId();
    const cid = this.clusterId();
    if (oid && servers.length > 0) {
      return `Servers for ${servers[0].ownerEmail}`;
    }
    if (cid && servers.length > 0) {
      return `Servers in ${servers[0].clusterName}`;
    }
    return 'All Servers';
  });

  ngOnInit(): void {
    this.route.queryParams
      .pipe(takeUntil(this.destroy$))
      .subscribe((params) => {
        this.ownerId.set(params['ownerId'] ?? null);
        this.clusterId.set(params['clusterId'] ?? null);
        this.pageIndex.set(0);
        this.loadServers();
      });
    this.loadDiskUsage();
  }

  ngOnDestroy(): void {
    this.destroy$.next();
    this.destroy$.complete();
    // an in-flight list request must not outlive the page (it would write to the signals of a destroyed component)
    this.loadSub?.unsubscribe();
    this.loadSub = null;
  }

  onSearchInput(value: string): void {
    this.searchTerm.set(value);
    this.pageIndex.set(0);
  }

  /** The nz-table header of a sortable column (ascend -> descend -> none) as the `nzSortOrder` of that column. */
  sortOrderOf(key: AdminServerSortKey): NzTableSortOrder {
    if (this.sortKey() !== key) return null;
    return this.sortDirection() === 'asc' ? 'ascend' : 'descend';
  }

  onSortChange(key: AdminServerSortKey, order: NzTableSortOrder): void {
    if (order === 'ascend' || order === 'descend') {
      this.sortKey.set(key);
      this.sortDirection.set(order === 'ascend' ? 'asc' : 'desc');
    } else if (this.sortKey() === key) {
      this.sortKey.set(null);
    } else {
      // a "no sort" of a column that is not the sorted one changes nothing
      return;
    }
    this.pageIndex.set(0);
    this.loadServers();
  }

  onPageChange(event: PageEvent): void {
    this.pageIndex.set(event.pageIndex);
    this.pageSize.set(event.pageSize);
  }

  toggleBlock(server: AdminServerRow): void {
    const action$ = server.platformPaused
      ? this.adminService.unblockServer(server.id)
      : this.adminService.blockServer(server.id);

    action$.subscribe({
      next: () => {
        const updated = this.servers().map((s) =>
          s.id === server.id
            ? { ...s, platformPaused: !s.platformPaused }
            : s,
        );
        this.servers.set(updated);
      },
      error: (err: unknown) => {
        if (err instanceof HttpErrorResponse) {
          this.errorMessage.set(
            `Failed to toggle block: ${err.statusText}`,
          );
        }
      },
    });
  }

  toggleIpStickMode(server: AdminServerRow): void {
    const newValue = !server.ipStickMode;
    this.adminService.setIpStickMode(server.id, newValue).subscribe({
      next: () => {
        const updated = this.servers().map((s) =>
          s.id === server.id
            ? { ...s, ipStickMode: newValue }
            : s,
        );
        this.servers.set(updated);
      },
      error: (err: unknown) => {
        if (err instanceof HttpErrorResponse) {
          this.errorMessage.set(
            `Failed to toggle IP stick mode: ${err.statusText}`,
          );
        }
      },
    });
  }

  getDiskUsage(serverId: string): ServerDiskUsage | undefined {
    return this.diskUsageMap().get(serverId);
  }

  formatBytes(bytes: number): string {
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1048576) return (bytes / 1024).toFixed(1) + ' KB';
    if (bytes < 1073741824) return (bytes / 1048576).toFixed(1) + ' MB';
    return (bytes / 1073741824).toFixed(2) + ' GB';
  }

  confirmClearData(server: AdminServerRow): void {
    this.modal.confirm({
      nzTitle: this.translate.instant('admin.clearData'),
      nzContent: this.translate.instant('admin.clearDataConfirm'),
      nzOkText: this.translate.instant('admin.clearData'),
      nzOkDanger: true,
      nzCancelText: this.translate.instant('common.cancel'),
      nzOnOk: () => this.executeClearData(server),
    });
  }

  confirmVacuum(): void {
    this.modal.confirm({
      nzTitle: this.translate.instant('admin.vacuumMetrics'),
      nzContent: this.translate.instant('admin.vacuumConfirm'),
      nzOkText: this.translate.instant('admin.vacuumMetrics'),
      nzOkDanger: true,
      nzCancelText: this.translate.instant('common.cancel'),
      nzOnOk: () => this.executeVacuum(),
    });
  }

  private executeClearData(server: AdminServerRow): void {
    this.adminService.clearServerMetrics(server.id).subscribe({
      next: () => {
        this.message.success(
          this.translate.instant('admin.dataCleared'),
        );
        this.loadDiskUsage();
      },
      error: (err: unknown) => {
        if (err instanceof HttpErrorResponse) {
          this.errorMessage.set(
            `Failed to clear metrics: ${err.statusText}`,
          );
        }
      },
    });
  }

  private executeVacuum(): void {
    this.adminService.vacuumMetrics().subscribe({
      next: () => {
        this.message.success(
          this.translate.instant('admin.vacuumStarted'),
        );
      },
      error: (err: unknown) => {
        if (err instanceof HttpErrorResponse) {
          this.errorMessage.set(
            `Failed to start vacuum: ${err.statusText}`,
          );
        }
      },
    });
  }

  private loadDiskUsage(): void {
    this.adminService.getServerDiskUsage().subscribe({
      next: (usages) => {
        const map = new Map<string, ServerDiskUsage>();
        for (const u of usages) {
          map.set(u.serverId, u);
        }
        this.diskUsageMap.set(map);
      },
      error: () => {
        // Non-critical — leave map empty
      },
    });
  }

  private loadServers(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    // a newer request (another sort click, a filter change) supersedes the one in flight
    this.loadSub?.unsubscribe();
    const key = this.sortKey();
    this.loadSub = this.adminService
      .getAdminServers(
        this.ownerId() ?? undefined,
        this.clusterId() ?? undefined,
        key ?? undefined,
        key ? this.sortDirection() : undefined,
      )
      .subscribe({
        next: (servers) => {
          this.servers.set(servers);
          this.loading.set(false);
        },
        error: (err: unknown) => {
          this.loading.set(false);
          if (err instanceof HttpErrorResponse) {
            this.errorMessage.set(
              `Failed to load servers: ${err.statusText}`,
            );
          } else {
            this.errorMessage.set('Failed to load servers.');
          }
        },
      });
  }
}
