import { Component, inject, signal, OnInit } from '@angular/core';
import { Router } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzTableModule } from 'ng-zorro-antd/table';
import { NzInputModule } from 'ng-zorro-antd/input';
import { NzFormModule } from 'ng-zorro-antd/form';
import { TranslateModule } from '@ngx-translate/core';
import { NzModalService } from 'ng-zorro-antd/modal';
import { NzMessageService } from 'ng-zorro-antd/message';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
import { RelativeTimePipe } from '../../shared/pipes';
import { ClusterService } from '../../core/api/cluster.service';
import { Cluster, CreateClusterDto } from '../../core/models/cluster.model';
import { getApiErrorMessage } from '../../core/utils/type-guards';
import { escapeHtml } from '../../core/utils/escape-html';

@Component({
  selector: 'app-cluster-list',
  standalone: true,
  imports: [
    FormsModule,
    NzCardModule,
    NzButtonModule,
    NzIconModule,
    NzTableModule,
    NzInputModule,
    NzFormModule,
    TranslateModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    RelativeTimePipe,
  ],
  templateUrl: './cluster-list.component.html',
  styleUrl: './cluster-list.component.scss',
})
export class ClusterListComponent implements OnInit {
  private readonly clusterService = inject(ClusterService);
  private readonly router = inject(Router);
  private readonly message = inject(NzMessageService);
  private readonly modal = inject(NzModalService);

  readonly clusters = signal<Cluster[]>([]);
  readonly loading = signal(false);
  readonly creating = signal(false);
  readonly errorMessage = signal('');
  readonly showCreateForm = signal(false);

  newClusterName = '';
  searchTerm = '';
  private searchTimeout: ReturnType<typeof setTimeout> | null = null;

  readonly sortByName = (a: Cluster, b: Cluster): number => a.name.localeCompare(b.name);
  readonly sortByThreshold = (a: Cluster, b: Cluster): number => a.offlineThresholdSeconds - b.offlineThresholdSeconds;
  readonly sortByCreatedAt = (a: Cluster, b: Cluster): number => a.createdAt.localeCompare(b.createdAt);

  ngOnInit(): void {
    this.loadClusters();
  }

  navigateToDetail(id: string): void {
    void this.router.navigate(['/clusters', id]);
  }

  onSearch(): void {
    if (this.searchTimeout) {
      clearTimeout(this.searchTimeout);
    }
    this.searchTimeout = setTimeout(() => this.loadClusters(), 300);
  }

  confirmDelete(cluster: Cluster): void {
    this.modal.confirm({
      nzTitle: 'Delete Cluster',
      nzContent: `Are you sure you want to delete "${escapeHtml(cluster.name)}"? This cannot be undone.`,
      nzOkText: 'Delete',
      nzOkDanger: true,
      nzOnOk: () => this.deleteCluster(cluster.id),
    });
  }

  onCreate(): void {
    if (!this.newClusterName) {
      return;
    }

    this.creating.set(true);

    const dto: CreateClusterDto = {
      name: this.newClusterName,
    };

    this.clusterService.create(dto).subscribe({
      next: () => {
        this.creating.set(false);
        this.showCreateForm.set(false);
        this.newClusterName = '';
        this.message.success('Cluster created');
        this.loadClusters();
      },
      error: (err: unknown) => {
        this.creating.set(false);
        if (err instanceof HttpErrorResponse) {
          this.message.error(getApiErrorMessage(err.error, 'Failed to create cluster'));
        }
      },
    });
  }

  private deleteCluster(id: string): void {
    this.clusterService.delete(id).subscribe({
      next: () => {
        this.message.success('Cluster deleted');
        this.loadClusters();
      },
      error: (err: unknown) => {
        if (err instanceof HttpErrorResponse) {
          this.message.error(getApiErrorMessage(err.error, 'Failed to delete cluster'));
        }
      },
    });
  }

  private loadClusters(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.clusterService.getAll(this.searchTerm || undefined).subscribe({
      next: (clusters) => {
        this.clusters.set(clusters);
        this.loading.set(false);
      },
      error: (err: unknown) => {
        this.loading.set(false);
        if (err instanceof HttpErrorResponse) {
          this.errorMessage.set(`Failed to load clusters: ${err.statusText}`);
        } else {
          this.errorMessage.set('Failed to load clusters.');
        }
      },
    });
  }
}
