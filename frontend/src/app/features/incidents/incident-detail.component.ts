import { Component, inject, signal, OnInit, input } from '@angular/core';
import { MatCardModule } from '@angular/material/card';
import { MatButtonModule } from '@angular/material/button';
import { MatIconModule } from '@angular/material/icon';
import { MatChipsModule } from '@angular/material/chips';
import { MatDividerModule } from '@angular/material/divider';
import { MatListModule } from '@angular/material/list';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components/loading-spinner.component';
import { EmptyStateComponent } from '../../shared/components/empty-state.component';
import { RelativeTimePipe } from '../../shared/pipes/relative-time.pipe';
import { IncidentService } from '../../core/api/incident.service';
import { Incident, IncidentEvent } from '../../core/models/incident.model';

@Component({
  selector: 'app-incident-detail',
  standalone: true,
  imports: [
    MatCardModule,
    MatButtonModule,
    MatIconModule,
    MatChipsModule,
    MatDividerModule,
    MatListModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    RelativeTimePipe,
  ],
  template: `
    <div class="page-container">
      @if (loading()) {
        <app-loading-spinner message="Loading incident..." />
      } @else if (errorMessage()) {
        <div class="error-message">{{ errorMessage() }}</div>
      } @else if (incident()) {
        <div class="page-header">
          <h1>Incident: {{ incident()!.type }}</h1>
          <mat-chip-set>
            <mat-chip [class.severity-warn]="incident()!.severity === 'Warn'"
                      [class.severity-crit]="incident()!.severity === 'Critical'">
              {{ incident()!.severity }}
            </mat-chip>
            @if (!incident()!.endedAt) {
              <mat-chip class="active-chip">Active</mat-chip>
            } @else {
              <mat-chip>Resolved</mat-chip>
            }
          </mat-chip-set>
        </div>

        <mat-card class="detail-card">
          <mat-card-header>
            <mat-card-title>Details</mat-card-title>
          </mat-card-header>
          <mat-card-content>
            <div class="detail-grid">
              <div class="detail-item">
                <span class="detail-label">Incident ID</span>
                <span class="detail-value monospace">{{ incident()!.id }}</span>
              </div>
              <div class="detail-item">
                <span class="detail-label">Cluster ID</span>
                <span class="detail-value monospace">{{ incident()!.clusterId }}</span>
              </div>
              @if (incident()!.serverId) {
                <div class="detail-item">
                  <span class="detail-label">Server ID</span>
                  <span class="detail-value monospace">{{ incident()!.serverId }}</span>
                </div>
              }
              <div class="detail-item">
                <span class="detail-label">Started</span>
                <span class="detail-value">{{ incident()!.startedAt | relativeTime }}</span>
              </div>
              @if (incident()!.endedAt) {
                <div class="detail-item">
                  <span class="detail-label">Ended</span>
                  <span class="detail-value">{{ incident()!.endedAt | relativeTime }}</span>
                </div>
              }
              <div class="detail-item">
                <span class="detail-label">Global</span>
                <span class="detail-value">{{ incident()!.isGlobal ? 'Yes' : 'No' }}</span>
              </div>
            </div>
          </mat-card-content>
        </mat-card>

        <mat-card class="events-card">
          <mat-card-header>
            <mat-card-title>Events Timeline</mat-card-title>
          </mat-card-header>
          <mat-card-content>
            @if (eventsLoading()) {
              <app-loading-spinner message="Loading events..." [diameter]="32" />
            } @else if (events().length === 0) {
              <app-empty-state
                icon="event_note"
                title="No events"
                message="No events have been recorded for this incident." />
            } @else {
              <mat-list>
                @for (event of events(); track event.id) {
                  <mat-list-item>
                    <mat-icon matListItemIcon>event</mat-icon>
                    <span matListItemTitle>{{ event.eventType }}</span>
                    <span matListItemLine>{{ event.message }}</span>
                    <span matListItemMeta>{{ event.createdAt | relativeTime }}</span>
                  </mat-list-item>
                }
              </mat-list>
            }
          </mat-card-content>
        </mat-card>
      }
    </div>
  `,
  styles: `
    .detail-card,
    .events-card {
      margin-bottom: 24px;
    }

    .detail-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(300px, 1fr));
      gap: 16px;
      margin-top: 16px;
    }

    .detail-item {
      display: flex;
      flex-direction: column;
      gap: 4px;
    }

    .detail-label {
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      opacity: 0.6;
    }

    .detail-value {
      font-size: 16px;
    }

    .monospace {
      font-family: 'Roboto Mono', monospace;
      font-size: 14px;
    }

    .severity-warn {
      --mdc-chip-label-text-color: #ff9800;
    }

    .severity-crit {
      --mdc-chip-label-text-color: #f44336;
    }

    .active-chip {
      --mdc-chip-label-text-color: #f44336;
    }
  `,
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
