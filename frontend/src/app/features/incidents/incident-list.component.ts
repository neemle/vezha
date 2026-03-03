import { Component, inject, signal, OnInit, input } from '@angular/core';
import { Router } from '@angular/router';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
import { RelativeTimePipe } from '../../shared/pipes';
import { IncidentService } from '../../core/api/incident.service';
import { Incident } from '../../core/models/incident.model';

@Component({
  selector: 'app-incident-list',
  standalone: true,
  imports: [
    NzCardModule,
    NzIconModule,
    NzTagModule,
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

  ngOnInit(): void {
    this.loadIncidents();
  }

  navigateToDetail(incidentId: string): void {
    void this.router.navigate(['/incidents', incidentId]);
  }

  private loadIncidents(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.incidentService.getByCluster(this.id()).subscribe({
      next: (incidents) => {
        this.incidents.set(incidents);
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
