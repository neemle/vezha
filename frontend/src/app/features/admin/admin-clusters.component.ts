import {
  Component, inject, signal, computed, OnInit, OnDestroy,
} from '@angular/core';
import { ActivatedRoute } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { Subject, takeUntil } from 'rxjs';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzInputModule } from 'ng-zorro-antd/input';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzTableModule } from 'ng-zorro-antd/table';
import { NzTooltipModule } from 'ng-zorro-antd/tooltip';
import { TranslateModule } from '@ngx-translate/core';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
import { PaginatorComponent, PageEvent } from '../../shared/components';
import { RelativeTimePipe } from '../../shared/pipes';
import { PlatformAdminService } from '../../core/api/platform-admin.service';
import { AdminClusterDetail } from '../../core/models/platform-admin.model';

@Component({
  selector: 'app-admin-clusters',
  standalone: true,
  imports: [
    FormsModule,
    NzCardModule,
    NzIconModule,
    NzInputModule,
    NzTagModule,
    NzTableModule,
    NzTooltipModule,
    TranslateModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    PaginatorComponent,
    RelativeTimePipe,
  ],
  templateUrl: './admin-clusters.component.html',
  styleUrl: './admin-clusters.component.scss',
})
export class AdminClustersComponent implements OnInit, OnDestroy {
  private readonly adminService = inject(PlatformAdminService);
  private readonly route = inject(ActivatedRoute);
  private readonly destroy$ = new Subject<void>();

  readonly clusters = signal<AdminClusterDetail[]>([]);
  readonly loading = signal(false);
  readonly errorMessage = signal('');
  readonly searchTerm = signal('');
  readonly ownerId = signal<string | null>(null);
  readonly ownerName = signal<string | null>(null);
  readonly pageIndex = signal(0);
  readonly pageSize = signal(50);

  readonly filteredClusters = computed(() => {
    const term = this.searchTerm().toLowerCase().trim();
    if (!term) return this.clusters();
    return this.clusters().filter((c) =>
      c.name.toLowerCase().includes(term),
    );
  });

  readonly pagedClusters = computed(() => {
    const all = this.filteredClusters();
    const start = this.pageIndex() * this.pageSize();
    return all.slice(start, start + this.pageSize());
  });

  readonly title = computed(() => {
    const name = this.ownerName();
    return name ? `Clusters for ${name}` : 'All Clusters';
  });

  ngOnInit(): void {
    this.route.queryParams
      .pipe(takeUntil(this.destroy$))
      .subscribe((params) => {
        const id = params['ownerId'] ?? null;
        this.ownerId.set(id);
        this.pageIndex.set(0);
        this.loadClusters();
      });
  }

  ngOnDestroy(): void {
    this.destroy$.next();
    this.destroy$.complete();
  }

  onSearchInput(value: string): void {
    this.searchTerm.set(value);
    this.pageIndex.set(0);
  }

  onPageChange(event: PageEvent): void {
    this.pageIndex.set(event.pageIndex);
    this.pageSize.set(event.pageSize);
  }

  formatIncident(cluster: AdminClusterDetail): string {
    if (!cluster.lastIncidentTitle) return '-';
    const ongoing = !cluster.lastIncidentEndedAt;
    const suffix = ongoing ? ' (ongoing)' : '';
    return `${cluster.lastIncidentTitle}${suffix}`;
  }

  private loadClusters(): void {
    this.loading.set(true);
    this.errorMessage.set('');
    const id = this.ownerId() ?? undefined;

    this.adminService.getClusters(id).subscribe({
      next: (clusters) => {
        this.clusters.set(clusters);
        if (id && clusters.length > 0) {
          this.ownerName.set(clusters[0].customerName);
        } else if (id) {
          this.ownerName.set(null);
        } else {
          this.ownerName.set(null);
        }
        this.loading.set(false);
      },
      error: (err: unknown) => {
        this.loading.set(false);
        if (err instanceof HttpErrorResponse) {
          this.errorMessage.set(
            `Failed to load clusters: ${err.statusText}`,
          );
        } else {
          this.errorMessage.set('Failed to load clusters.');
        }
      },
    });
  }
}
