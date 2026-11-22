import { Component, inject, signal, OnInit } from '@angular/core';
import { Router } from '@angular/router';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzStatisticModule } from 'ng-zorro-antd/statistic';
import { TranslateModule } from '@ngx-translate/core';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
import { RelativeTimePipe } from '../../shared/pipes';
import { ClusterService } from '../../core/api/cluster.service';
import { IncidentService } from '../../core/api/incident.service';
import { Cluster } from '../../core/models/cluster.model';
import {
  AUDIT_READ_ROLES,
  MyRole,
  isGrantHolderAnswer,
  roleAllows,
} from '../../core/utils/server-roles';
import { ClusterStats } from '../../core/models/incident.model';

@Component({
  selector: 'app-dashboard',
  standalone: true,
  imports: [
    NzCardModule,
    NzButtonModule,
    NzIconModule,
    NzTagModule,
    NzStatisticModule,
    TranslateModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    RelativeTimePipe,
  ],
  templateUrl: './dashboard.component.html',
  styleUrl: './dashboard.component.scss',
})
export class DashboardComponent implements OnInit {
  private readonly clusterService = inject(ClusterService);
  private readonly incidentService = inject(IncidentService);
  private readonly router = inject(Router);

  readonly clusters = signal<Cluster[]>([]);
  readonly clusterStats = signal<Map<string, ClusterStats>>(new Map());
  readonly loading = signal(false);
  readonly errorMessage = signal('');

  /** The caller's role per cluster (`my-role`). A cluster with no entry (not answered yet, or
   *  the call failed) shows no Audit button: fail closed (VEZHA-207). `forbidden`: `my-role`
   *  answered 403 for a cluster the list returned, which only a legacy access-grant holder
   *  (ranked as Owner by the backend) gets. */
  private readonly roles = signal<Map<string, { me: MyRole | null; forbidden: boolean }>>(new Map());

  ngOnInit(): void {
    this.loadClusters();
  }

  navigateToCluster(id: string): void {
    void this.router.navigate(['/clusters', id]);
  }

  navigateToServers(clusterId: string, event: Event): void {
    event.stopPropagation();
    void this.router.navigate(['/clusters', clusterId, 'servers']);
  }

  navigateToIncidents(clusterId: string, event: Event): void {
    event.stopPropagation();
    void this.router.navigate(['/clusters', clusterId, 'incidents']);
  }

  navigateToAudit(clusterId: string, event: Event): void {
    event.stopPropagation();
    void this.router.navigate(['/clusters', clusterId, 'audit']);
  }

  /** Whether the Audit button of this cluster is shown: the backend's audit-read gate
   *  (`get_audit_by_cluster`) lets Owner, Admin, a platform admin and a grant holder through. */
  canReadAudit(clusterId: string): boolean {
    const entry = this.roles().get(clusterId);
    return entry !== undefined && roleAllows(entry.me, AUDIT_READ_ROLES, entry.forbidden);
  }

  getStats(clusterId: string): ClusterStats | undefined {
    return this.clusterStats().get(clusterId);
  }

  private loadMyRole(clusterId: string): void {
    const put = (me: MyRole | null, forbidden: boolean): void =>
      this.roles.update((map) => new Map(map).set(clusterId, { me, forbidden }));
    this.clusterService.getMyRole(clusterId).subscribe({
      next: (me) => put(me, false),
      error: (err: unknown) => put(null, isGrantHolderAnswer(err)),
    });
  }

  private loadClusters(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.clusterService.getAll().subscribe({
      next: (clusters) => {
        this.clusters.set(clusters);
        this.loading.set(false);
        // Load stats for each cluster
        for (const cluster of clusters) {
          this.loadMyRole(cluster.id);
          this.incidentService.getClusterStats(cluster.id).subscribe({
            next: (stats) => {
              this.clusterStats.update((map) => {
                const newMap = new Map(map);
                newMap.set(cluster.id, stats);
                return newMap;
              });
            },
          });
        }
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
