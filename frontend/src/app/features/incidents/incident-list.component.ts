import {
  Component,
  inject,
  signal,
  computed,
  OnInit,
  input,
} from '@angular/core';
import { Router } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { NzTableModule } from 'ng-zorro-antd/table';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzSelectModule } from 'ng-zorro-antd/select';
import { HttpErrorResponse } from '@angular/common/http';
import { TranslateModule } from '@ngx-translate/core';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
import { RelativeTimePipe } from '../../shared/pipes';
import { IncidentService } from '../../core/api/incident.service';
import { Incident } from '../../core/models/incident.model';

type StatusFilter = 'all' | 'new' | 'acknowledged';

@Component({
  selector: 'app-incident-list',
  standalone: true,
  imports: [
    FormsModule,
    NzTableModule,
    NzTagModule,
    NzButtonModule,
    NzIconModule,
    NzSelectModule,
    TranslateModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    RelativeTimePipe,
  ],
  templateUrl: './incident-list.component.html',
  styleUrl: './incident-list.component.scss',
})
export class IncidentListComponent implements OnInit {
  private readonly incidentService = inject(IncidentService);
  private readonly router = inject(Router);

  readonly id = input.required<string>();

  readonly incidents = signal<Incident[]>([]);
  readonly loading = signal(false);
  readonly errorMessage = signal('');
  readonly total = signal(0);
  readonly page = signal(1);
  readonly pageSize = signal(20);

  readonly statusFilter = signal<StatusFilter>('all');
  readonly serverFilter = signal<string>('');

  readonly serverOptions = computed(() => {
    const names = new Set<string>();
    for (const inc of this.incidents()) {
      if (inc.serverName) {
        names.add(inc.serverName);
      }
    }
    return [...names].sort();
  });

  readonly filteredIncidents = computed(() => {
    let list = this.incidents();
    const status = this.statusFilter();
    if (status === 'new') {
      list = list.filter((i) => !i.acknowledgedAt);
    } else if (status === 'acknowledged') {
      list = list.filter((i) => !!i.acknowledgedAt);
    }
    const server = this.serverFilter();
    if (server) {
      list = list.filter((i) => i.serverName === server);
    }
    return list;
  });

  ngOnInit(): void {
    this.loadIncidents();
  }

  navigateToDetail(incidentId: string): void {
    void this.router.navigate([
      '/clusters',
      this.id(),
      'incidents',
      incidentId,
    ]);
  }

  onPageChange(page: number): void {
    this.page.set(page);
    this.loadIncidents();
  }

  onPageSizeChange(size: number): void {
    this.pageSize.set(size);
    this.page.set(1);
    this.loadIncidents();
  }

  onStatusFilterChange(value: StatusFilter): void {
    this.statusFilter.set(value);
  }

  onServerFilterChange(value: string): void {
    this.serverFilter.set(value);
  }

  acknowledge(incident: Incident, event: Event): void {
    event.stopPropagation();
    this.incidentService
      .acknowledge(this.id(), incident.id)
      .subscribe({
        next: (updated) => {
          this.incidents.update((list) =>
            list.map((i) => (i.id === updated.id ? updated : i)),
          );
        },
      });
  }

  isNew(incident: Incident): boolean {
    return !incident.acknowledgedAt;
  }

  isActive(incident: Incident): boolean {
    return !incident.endedAt;
  }

  private loadIncidents(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.incidentService
      .getByCluster(this.id(), this.page(), this.pageSize())
      .subscribe({
        next: (response) => {
          this.incidents.set(response.items);
          this.total.set(response.total);
          this.loading.set(false);
        },
        error: (err: unknown) => {
          this.loading.set(false);
          if (err instanceof HttpErrorResponse) {
            this.errorMessage.set(
              `Failed to load incidents: ${err.statusText}`,
            );
          } else {
            this.errorMessage.set('Failed to load incidents.');
          }
        },
      });
  }
}
