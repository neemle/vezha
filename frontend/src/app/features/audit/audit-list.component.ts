import { Component, inject, signal, OnInit, input } from '@angular/core';
import { SlicePipe } from '@angular/common';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzTableModule } from 'ng-zorro-antd/table';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { HttpErrorResponse } from '@angular/common/http';
import { TranslateModule } from '@ngx-translate/core';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
import { PaginatorComponent, PageEvent } from '../../shared/components';
import { RelativeTimePipe } from '../../shared/pipes';
import { AuditService } from '../../core/api/audit.service';
import { AuditLog } from '../../core/models/audit-log.model';
import { getApiErrorMessage } from '../../core/utils/type-guards';

@Component({
  selector: 'app-audit-list',
  standalone: true,
  imports: [
    SlicePipe,
    NzCardModule,
    NzTableModule,
    NzIconModule,
    NzButtonModule,
    NzTagModule,
    TranslateModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    PaginatorComponent,
    RelativeTimePipe,
  ],
  templateUrl: './audit-list.component.html',
  styleUrl: './audit-list.component.scss',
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

  ngOnInit(): void {
    this.loadAudit();
  }

  onPageChange(event: PageEvent): void {
    this.pageIndex.set(event.pageIndex);
    this.pageSize.set(event.pageSize);
    this.loadAudit();
  }

  actionColor(action: string): string {
    switch (action) {
      case 'TerminalOpen': return 'blue';
      case 'TerminalClose': return 'default';
      case 'TerminalCommand': return 'green';
      case 'AcknowledgeIncident': return 'orange';
      // VEZHA-106: the writes of alert rules, rule groups and process favourites
      case 'CreateAlertRule':
      case 'CreateAlertRuleGroup':
      case 'CreateProcessFavorite': return 'green';
      case 'UpdateAlertRule':
      case 'UpdateAlertRuleGroup': return 'blue';
      case 'DeleteAlertRule':
      case 'DeleteAlertRuleGroup':
      case 'DeleteProcessFavorite': return 'red';
      default: return 'default';
    }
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
            // VEZHA-207: the server's own text first (a refusal is a 403 whose body carries its
            // message, while its statusText is empty over HTTP/2), then the status text.
            this.errorMessage.set(
              `Failed to load audit log: ${getApiErrorMessage(err.error, err.statusText)}`,
            );
          } else {
            this.errorMessage.set('Failed to load audit log.');
          }
        },
      });
  }
}
