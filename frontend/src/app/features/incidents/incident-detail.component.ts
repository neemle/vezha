import { Component, inject, signal, OnInit, input } from '@angular/core';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzDividerModule } from 'ng-zorro-antd/divider';
import { NzListModule } from 'ng-zorro-antd/list';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
import { RelativeTimePipe } from '../../shared/pipes';
import { IncidentService } from '../../core/api/incident.service';
import { Incident, IncidentEvent } from '../../core/models/incident.model';

@Component({
  selector: 'app-incident-detail',
  standalone: true,
  imports: [
    NzCardModule,
    NzIconModule,
    NzTagModule,
    NzDividerModule,
    NzListModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    RelativeTimePipe,
  ],
  templateUrl: './incident-detail.component.html',
  styleUrl: './incident-detail.component.scss',
})
export class IncidentDetailComponent implements OnInit {
  private readonly incidentService = inject(IncidentService);

  readonly id = input.required<string>();

  readonly incident = signal<Incident | null>(null);
  readonly events = signal<IncidentEvent[]>([]);
  readonly loading = signal(false);
  readonly eventsLoading = signal(false);
  readonly errorMessage = signal('');

  ngOnInit(): void {
    this.loadIncident();
    this.loadEvents();
  }

  private loadIncident(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.incidentService.getById(this.id()).subscribe({
      next: (incident) => {
        this.incident.set(incident);
        this.loading.set(false);
      },
      error: (err: unknown) => {
        this.loading.set(false);
        if (err instanceof HttpErrorResponse) {
          this.errorMessage.set(
            `Failed to load incident: ${err.statusText}`,
          );
        } else {
          this.errorMessage.set('Failed to load incident.');
        }
      },
    });
  }

  private loadEvents(): void {
    this.eventsLoading.set(true);

    this.incidentService.getEvents(this.id()).subscribe({
      next: (events) => {
        this.events.set(events);
        this.eventsLoading.set(false);
      },
      error: () => {
        this.eventsLoading.set(false);
      },
    });
  }
}
