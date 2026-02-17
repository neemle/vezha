import { Component, inject, signal, OnInit, input } from '@angular/core';
import { MatCardModule } from '@angular/material/card';
import { MatTableModule } from '@angular/material/table';
import { MatIconModule } from '@angular/material/icon';
import { MatButtonModule } from '@angular/material/button';
import { PageEvent } from '@angular/material/paginator';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components/loading-spinner.component';
import { EmptyStateComponent } from '../../shared/components/empty-state.component';
import { PaginatorComponent } from '../../shared/components/paginator.component';
import { RelativeTimePipe } from '../../shared/pipes/relative-time.pipe';
import { AuditService } from '../../core/api/audit.service';
import { AuditLog } from '../../core/models/audit-log.model';

@Component({
  selector: 'app-audit-list',
  standalone: true,
  imports: [
    MatCardModule,
    MatTableModule,
    MatIconModule,
    MatButtonModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    PaginatorComponent,
    RelativeTimePipe,
  ],
  template: `
    <div class="page-container">
      <div class="page-header">
        <h1>Audit Log</h1>
      </div>

      @if (loading()) {
        <app-loading-spinner message="Loading audit log..." />
      } @else if (errorMessage()) {
        <div class="error-message">{{ errorMessage() }}</div>
      } @else if (items().length === 0) {
        <app-empty-state
          icon="history"
          title="No audit entries"
          message="No audit log entries found for this cluster." />
      } @else {
        <mat-card>
          <table mat-table [dataSource]="items()" class="audit-table">
            <ng-container matColumnDef="createdAt">
              <th mat-header-cell *matHeaderCellDef>Time</th>
              <td mat-cell *matCellDef="let row">{{ row.createdAt | relativeTime }}</td>
            </ng-container>

            <ng-container matColumnDef="action">
              <th mat-header-cell *matHeaderCellDef>Action</th>
              <td mat-cell *matCellDef="let row">{{ row.action }}</td>
            </ng-container>

            <ng-container matColumnDef="actorType">
              <th mat-header-cell *matHeaderCellDef>Actor Type</th>
              <td mat-cell *matCellDef="let row">{{ row.actorType }}</td>
            </ng-container>

            <ng-container matColumnDef="actorId">
              <th mat-header-cell *matHeaderCellDef>Actor ID</th>
              <td mat-cell *matCellDef="let row" class="monospace">{{ row.actorId }}</td>
            </ng-container>

            <ng-container matColumnDef="resourceType">
              <th mat-header-cell *matHeaderCellDef>Resource</th>
              <td mat-cell *matCellDef="let row">{{ row.resourceType }}</td>
            </ng-container>

            <ng-container matColumnDef="ip">
              <th mat-header-cell *matHeaderCellDef>IP</th>
              <td mat-cell *matCellDef="let row">{{ row.ip ?? '-' }}</td>
            </ng-container>

            <tr mat-header-row *matHeaderRowDef="displayedColumns"></tr>
            <tr mat-row *matRowDef="let row; columns: displayedColumns"></tr>
          </table>

          <app-paginator
            [totalItems]="totalItems()"
            [pageSize]="pageSize()"
            [pageIndex]="pageIndex()"
            (pageChange)="onPageChange($event)" />
        </mat-card>
      }
    </div>
  `,
  styles: `
    .audit-table {
      width: 100%;
    }

    .monospace {
      font-family: 'Roboto Mono', monospace;
      font-size: 12px;
    }
  `,
})
export class AuditListComponent implements OnInit {
  private readonly auditService = inject(AuditService);

  readonly id = input.required<string>();

  readonly items = signal<AuditLog[]>([]);
  readonly totalItems = signal(0);
  readonly pageSize = signal(50);
  readonly pageIndex = signal(0);
  readonly loading = signal(false);
  readonly errorMessage = signal('');

  readonly displayedColumns = [
    'createdAt',
    'action',
    'actorType',
    'actorId',
    'resourceType',
    'ip',
  ];

  ngOnInit(): void {
    this.loadAudit();
  }

  onPageChange(event: PageEvent): void {
    this.pageIndex.set(event.pageIndex);
    this.pageSize.set(event.pageSize);
    this.loadAudit();
  }

  private loadAudit(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    const page = this.pageIndex() + 1;
    this.auditService
      .getByCluster(this.id(), page, this.pageSize())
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
              `Failed to load audit log: ${err.statusText}`,
            );
          } else {
            this.errorMessage.set('Failed to load audit log.');
          }
        },
      });
  }
}
