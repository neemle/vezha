import { Component, inject, signal, OnInit, input } from '@angular/core';
import { Router } from '@angular/router';
import { MatCardModule } from '@angular/material/card';
import { MatButtonModule } from '@angular/material/button';
import { MatIconModule } from '@angular/material/icon';
import { MatChipsModule } from '@angular/material/chips';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components/loading-spinner.component';
import { EmptyStateComponent } from '../../shared/components/empty-state.component';
import { RelativeTimePipe } from '../../shared/pipes/relative-time.pipe';
import { IncidentService } from '../../core/api/incident.service';
import { Incident } from '../../core/models/incident.model';

@Component({
  selector: 'app-incident-list',
  standalone: true,
  imports: [
    MatCardModule,
    MatButtonModule,
    MatIconModule,
    MatChipsModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    RelativeTimePipe,
  ],
  template: `
    <div class="page-container">
      <div class="page-header">
        <h1>Incidents</h1>
      </div>

      @if (loading()) {
        <app-loading-spinner message="Loading incidents..." />
      } @else if (errorMessage()) {
        <div class="error-message">{{ errorMessage() }}</div>
      } @else if (incidents().length === 0) {
        <app-empty-state
          icon="check_circle"
          title="No incidents"
          message="No incidents have been recorded for this cluster." />
      } @else {
        <div class="card-grid">
          @for (incident of incidents(); track incident.id) {
            <mat-card
              class="incident-card"
              [class.active-incident]="!incident.endedAt"
              (click)="navigateToDetail(incident.id)">
              <mat-card-header>
                <mat-icon mat-card-avatar [class.severity-warn]="incident.severity === 'Warn'"
                          [class.severity-crit]="incident.severity === 'Critical'">
                  {{ incident.isGlobal ? 'public' : 'person' }}
                </mat-icon>
                <mat-card-title>{{ incident.type }}</mat-card-title>
                <mat-card-subtitle>Started {{ incident.startedAt | relativeTime }}</mat-card-subtitle>
              </mat-card-header>
              <mat-card-content>
                <mat-chip-set>
                  <mat-chip [class.severity-warn]="incident.severity === 'Warn'"
                            [class.severity-crit]="incident.severity === 'Critical'">
                    {{ incident.severity }}
                  </mat-chip>
                  @if (incident.isGlobal) {
                    <mat-chip>Global</mat-chip>
                  }
                  @if (!incident.endedAt) {
                    <mat-chip class="active-chip">Active</mat-chip>
                  } @else {
                    <mat-chip>Resolved {{ incident.endedAt | relativeTime }}</mat-chip>
                  }
                </mat-chip-set>
                @if (incident.serverId) {
                  <p class="server-id">Server: {{ incident.serverId }}</p>
                }
              </mat-card-content>
            </mat-card>
          }
        </div>
      }
    </div>
  `,
  styles: `
    .incident-card {
      cursor: pointer;
      transition: transform 0.15s ease;
    }

    .incident-card:hover {
      transform: translateY(-2px);
    }

    .active-incident {
      border-left: 3px solid #f44336;
    }

    .severity-warn {
      color: #ff9800;
    }

    .severity-crit {
      color: #f44336;
    }

    .active-chip {
      --mdc-chip-label-text-color: #f44336;
    }

    .server-id {
      font-size: 13px;
      opacity: 0.6;
      margin-top: 8px;
      font-family: 'Roboto Mono', monospace;
    }
  `,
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
