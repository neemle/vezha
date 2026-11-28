import { Component, inject, signal, OnInit, input } from '@angular/core';
import { SlicePipe } from '@angular/common';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzTableModule } from 'ng-zorro-antd/table';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { HttpErrorResponse } from '@angular/common/http';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
import { PaginatorComponent, PageEvent } from '../../shared/components';
import { RelativeTimePipe } from '../../shared/pipes';
import { AuditService } from '../../core/api/audit.service';
import { AuditLog } from '../../core/models/audit-log.model';
import { getApiErrorMessage } from '../../core/utils/type-guards';

/**
 * VEZHA-25: the audit actions of the MCP feature (rust-backend `mcp/audit.rs`): `McpCall` is
 * written for a call of an MCP token (actorType `McpToken`), the other five by the administration
 * (actorType `User`: the signed-in person).
 */
export const MCP_AUDIT_ACTIONS: readonly string[] = [
  'McpCall',
  'McpTokenCreate',
  'McpTokenRevoke',
  'McpRevokeAll',
  'McpServerModeSet',
  'McpRootsSet',
];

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
  private readonly translate = inject(TranslateService);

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

  /**
   * VEZHA-25 A6: the text the Actor column shows. A row an MCP token wrote (`actorType` McpToken)
   * shows `MCP token: <name>` (the token's name is in `metadata.tokenName`) and NEVER the human the
   * token acts as: its `actorId` is the minting user's id (the backend already sends the label there,
   * and the UI does not rely on it). Every other row shows its actor as before.
   */
  actorLabel(row: AuditLog): string {
    if (row.actorType === 'McpToken') {
      const name = this.meta(row, 'tokenName');
      return name === ''
        ? this.translate.instant('audit.mcpTokenActorUnnamed')
        : this.translate.instant('audit.mcpTokenActor', { name });
    }
    return row.actorId;
  }

  /** True for the rows of the MCP feature: the calls of a token and the administration. */
  isMcpRow(row: AuditLog): boolean {
    return MCP_AUDIT_ACTIONS.includes(row.action);
  }

  /** The label of an action: the MCP ones are translated, the others keep their name. */
  actionLabel(action: string): string {
    return MCP_AUDIT_ACTIONS.includes(action)
      ? this.translate.instant(`audit.actions.${action}`)
      : action;
  }

  /** The details of an MCP row as plain text (metadata only: never a file's content). */
  mcpDetail(row: AuditLog): string {
    const t = (key: string, params?: Record<string, unknown>): string =>
      this.translate.instant(key, params);
    switch (row.action) {
      case 'McpCall': {
        const parts = [this.meta(row, 'tool') || t('audit.mcp.noTool')];
        const path = this.meta(row, 'path');
        if (path !== '') parts.push(path);
        const status = this.meta(row, 'status');
        if (status !== '') {
          const key = `audit.mcp.status.${status}`;
          const text = t(key);
          parts.push(`(${text === key ? status : text})`);
        }
        const reason = this.meta(row, 'reason');
        if (reason !== '') parts.push(reason);
        const bytes = this.meta(row, 'bytes');
        if (bytes !== '') parts.push(t('audit.mcp.bytes', { bytes }));
        return parts.join(' ');
      }
      case 'McpTokenCreate':
      case 'McpTokenRevoke':
        return t('audit.mcp.token', { name: this.meta(row, 'tokenName') });
      case 'McpRevokeAll':
        return t('audit.mcp.revokeAll', { count: this.meta(row, 'revoked') || '0' });
      case 'McpServerModeSet':
        return t('audit.mcp.modeSet', {
          server: this.meta(row, 'serverName'),
          from: this.meta(row, 'from'),
          to: this.meta(row, 'to'),
        });
      case 'McpRootsSet':
        return t(this.meta(row, 'widened') === 'true' ? 'audit.mcp.rootsWidened' : 'audit.mcp.roots', {
          server: this.meta(row, 'serverName'),
          count: this.meta(row, 'count') || '0',
        });
      default:
        return '';
    }
  }

  /** A metadata value as text (the backend sends numbers and booleans too), '' when absent. */
  private meta(row: AuditLog, key: string): string {
    const value: unknown = row.metadata?.[key];
    return value === undefined || value === null ? '' : String(value);
  }

  actionColor(action: string): string {
    switch (action) {
      // VEZHA-25 A6: the MCP calls and the administration of MCP access
      case 'McpCall': return 'purple';
      case 'McpTokenCreate': return 'green';
      case 'McpTokenRevoke':
      case 'McpRevokeAll': return 'red';
      case 'McpServerModeSet':
      case 'McpRootsSet': return 'orange';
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
