import {
  Component,
  DestroyRef,
  ElementRef,
  TemplateRef,
  OnDestroy,
  computed,
  effect,
  inject,
  input,
  signal,
  untracked,
  viewChild,
} from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { Subject, catchError, map, of, switchMap, take } from 'rxjs';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzInputModule } from 'ng-zorro-antd/input';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalRef, NzModalService } from 'ng-zorro-antd/modal';
import { NzSpinModule } from 'ng-zorro-antd/spin';
import { NzTableModule } from 'ng-zorro-antd/table';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { McpApiService } from '../../core/api/mcp-api.service';
import { ServerService } from '../../core/api/server.service';
import { McpTokenList, McpTokenStatus, McpTokenSummary } from '../../core/models/mcp.model';
import { Server } from '../../core/models/server.model';
import { labelDialog } from '../../core/utils/dialog-a11y';
import { escapeHtml } from '../../core/utils/escape-html';
import { pluralText } from '../../core/utils/plural-text';
import { isMcpDisabledError, mcpErrorKey, mcpErrorPlain } from '../../core/utils/mcp-errors';
import {
  MCP_MAX_ACTIVE_TOKENS,
  MCP_TTL_DEFAULT_SECONDS,
  MCP_TTL_OPTIONS,
  validateGrantServers,
  validateTokenName,
  validateTtl,
} from '../../core/utils/mcp-validation';
import {
  MCP_GRANT_ROLES,
  MCP_MANAGE_ROLES,
  MyRole,
  explicitRoleAllows,
  roleAllows,
} from '../../core/utils/server-roles';
import { LocalDatetimePipe, RelativeTimePipe } from '../../shared/pipes';

let nextCardId = 0;

/**
 * VEZHA-25 wave A (A6): the cluster-level list of MCP access tokens, on the cluster detail page.
 *
 * - Visible to the roles the backend lets list and revoke (`MCP_MANAGE_ROLES` by the ordinary
 *   ladder: Owner, Admin, platform admin, legacy grant holder); the CREATE button only to an
 *   EXPLICIT Admin or Owner member (`MCP_GRANT_ROLES`), because the backend refuses a platform
 *   admin who is not a member with 0x00100018.
 * - The token is in the answer of the mint ONLY. It is kept in one signal (`secret`), shown once in
 *   a dialog that cannot be closed by a click outside or Escape, and CLEARED when the dialog closes
 *   or the component is destroyed. It is never logged, stored (no `localStorage`, no cookie), put in
 *   a URL or in the client example (that one carries the placeholder `$VEZHA_MCP_TOKEN`).
 * - The list shows the prefix, name, level, servers, expiry, last use and status; revoke one and
 *   revoke all both confirm first (the existing destructive-confirm pattern, `modal.confirm` with
 *   `nzOkDanger`: a typed name is asked for mode `full` only, and `full` is not offered in wave A).
 * - A removed, demoted or PROMOTED member loses the tokens he minted (the backend's trigger): the
 *   copy says so.
 */
@Component({
  selector: 'app-mcp-tokens-card',
  standalone: true,
  imports: [
    FormsModule,
    NzButtonModule,
    NzCardModule,
    NzIconModule,
    NzInputModule,
    NzSpinModule,
    NzTableModule,
    NzTagModule,
    TranslateModule,
    LocalDatetimePipe,
    RelativeTimePipe,
  ],
  templateUrl: './mcp-tokens-card.component.html',
  styleUrl: './mcp-tokens-card.component.scss',
})
export class McpTokensCardComponent implements OnDestroy {
  private readonly mcp = inject(McpApiService);
  private readonly servers = inject(ServerService);
  private readonly message = inject(NzMessageService);
  private readonly modal = inject(NzModalService);
  private readonly translate = inject(TranslateService);
  private readonly destroyRef = inject(DestroyRef);

  readonly clusterId = input.required<string>();
  /** The caller's `my-role` answer; null while it loads or when it cannot be read. */
  readonly me = input<MyRole | null>(null);
  /** `my-role` answered 403 although the cluster loaded: a legacy access-grant holder. */
  readonly grantHolder = input(false);

  readonly uid = `mcp-tok-${nextCardId++}`;
  readonly ttlOptions = MCP_TTL_OPTIONS;

  readonly canManage = computed(() =>
    roleAllows(this.me(), MCP_MANAGE_ROLES, this.grantHolder()),
  );
  readonly canGrant = computed(() => explicitRoleAllows(this.me(), MCP_GRANT_ROLES));

  readonly list = signal<McpTokenList | null>(null);
  readonly loading = signal(false);
  readonly loadError = signal('');
  readonly mcpOff = signal(false);
  readonly showInactive = signal(false);
  readonly serverNames = signal<Map<string, string>>(new Map());
  readonly clusterServers = signal<Server[]>([]);
  readonly statusText = signal('');

  readonly limit = computed(() => this.list()?.limit ?? MCP_MAX_ACTIVE_TOKENS);
  readonly activeCount = computed(() => this.list()?.activeCount ?? 0);
  readonly atCap = computed(() => this.activeCount() >= this.limit());
  /** Tokens the list shows: all of them, or only the active ones (the default). */
  readonly visibleTokens = computed(() => {
    const tokens = this.list()?.tokens ?? [];
    return this.showInactive() ? tokens : tokens.filter((t) => t.status === 'active');
  });
  readonly inactiveCount = computed(
    () => (this.list()?.tokens ?? []).filter((t) => t.status !== 'active').length,
  );
  /** Revoke-all is offered while something is not revoked yet (the backend also revokes expired ones). */
  readonly canRevokeAll = computed(
    () => this.canManage() && (this.list()?.tokens ?? []).some((t) => t.status !== 'revoked'),
  );

  // ---- create dialog ----
  readonly createOpen = signal(false);
  readonly creating = signal(false);
  readonly createError = signal('');
  readonly newName = signal('');
  readonly newTtl = signal(MCP_TTL_DEFAULT_SECONDS);
  readonly newServerIds = signal<string[]>([]);
  readonly nameError = computed(() => {
    const key = this.newName() === '' ? null : validateTokenName(this.newName());
    return key ? this.translate.instant(key) : '';
  });
  readonly canCreate = computed(
    () =>
      this.canGrant() &&
      !this.mcpOff() &&
      !this.creating() &&
      !this.atCap() &&
      validateTokenName(this.newName()) === null &&
      validateGrantServers(this.newServerIds()) === null &&
      validateTtl(this.newTtl()) === null,
  );

  // ---- the one-time secret dialog ----
  /** The token, from the mint answer; '' whenever the dialog is closed. Never anywhere else. */
  readonly secret = signal('');
  readonly secretVisible = computed(() => this.secret() !== '');
  readonly createdName = signal('');
  readonly createdExpiresAt = signal('');
  readonly copied = signal(false);
  readonly copyFailed = signal(false);
  /** The MCP endpoint of this deployment, from the page's own origin (never a secret). */
  readonly mcpUrl = `${this.origin()}/mcp`;
  readonly clientExample = computed(
    () =>
      `claude mcp add --transport http vezha ${this.mcpUrl} --header "Authorization: Bearer $VEZHA_MCP_TOKEN"`,
  );

  private readonly createButton = viewChild('createButton', { read: ElementRef });
  private readonly secretInput = viewChild('secretInput', { read: ElementRef });
  private readonly createTpl = viewChild<TemplateRef<object>>('createTpl');
  private readonly createFooter = viewChild<TemplateRef<object>>('createFooter');
  private readonly secretTpl = viewChild<TemplateRef<object>>('secretTpl');
  private readonly secretFooter = viewChild<TemplateRef<object>>('secretFooter');
  private createRef: NzModalRef | null = null;
  private secretRef: NzModalRef | null = null;

  private loadRequested = false;
  /**
   * Every list load goes through this subject and `switchMap`: a newer load CANCELS the one still
   * in flight, so an older answer arriving last can never replace a newer one (a revoked token
   * would read as active until the next load: QA-A6-F04).
   */
  private readonly loadRequests = new Subject<void>();

  constructor() {
    this.loadRequests
      .pipe(
        switchMap(() =>
          this.mcp.listTokens(this.clusterId()).pipe(
            map((list) => ({ list, err: null as unknown })),
            catchError((err: unknown) => of({ list: null, err })),
          ),
        ),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe(({ list, err }) => {
        this.loading.set(false);
        if (list !== null) {
          this.list.set(list);
          return;
        }
        if (isMcpDisabledError(err)) {
          this.mcpOff.set(true);
          return;
        }
        this.loadError.set(mcpErrorPlain(err, this.translate, 'mcp.tokens.loadFailed'));
      });

    // Nothing is asked of the backend until the caller is known to be a role it answers (a Viewer
    // would only get the 403 `0x00100017`): the first time `canManage` turns true, load once.
    effect(() => {
      if (this.canManage() && !this.loadRequested) {
        this.loadRequested = true;
        untracked(() => {
          this.load();
          this.loadServers();
        });
      }
    });
  }

  ngOnDestroy(): void {
    this.clearSecret();
    this.closeCreateDialog();
  }

  private origin(): string {
    return typeof window !== 'undefined' ? window.location.origin : '';
  }

  load(): void {
    this.loading.set(true);
    this.loadError.set('');
    this.loadRequests.next();
  }

  private loadServers(): void {
    this.servers
      .getByCluster(this.clusterId())
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (list) => {
          this.clusterServers.set(list);
          this.serverNames.set(
            new Map(list.map((s) => [s.id, s.alias || s.name || s.hostname || s.id])),
          );
        },
        // The names are a convenience: without them the list shows short ids.
        error: () => undefined,
      });
  }

  serverLabel(serverId: string): string {
    return this.serverNames().get(serverId) ?? serverId.slice(0, 8);
  }

  statusKey(status: McpTokenStatus): string {
    return `mcp.tokens.status.${status}`;
  }

  statusColor(status: McpTokenStatus): string {
    return status === 'active' ? 'green' : status === 'expired' ? 'orange' : 'default';
  }

  // ---- create ----

  openCreate(): void {
    if (!this.canGrant()) return;
    this.newName.set('');
    this.newTtl.set(MCP_TTL_DEFAULT_SECONDS);
    this.newServerIds.set([]);
    this.createError.set('');
    this.createOpen.set(true);
    const title = this.translate.instant('mcp.create.title');
    this.createRef = this.modal.create({
      nzTitle: title,
      nzContent: this.createTpl(),
      nzFooter: this.createFooter(),
      nzMaskClosable: false,
      // the X and Escape
      nzOnCancel: () => this.cancelCreate(),
    });
    labelDialog(this.createRef, title);
  }

  cancelCreate(): void {
    const ref = this.createRef;
    this.closeCreateDialog();
    this.focusCreateButtonAfter(ref);
  }

  private closeCreateDialog(): void {
    this.createOpen.set(false);
    const ref = this.createRef;
    this.createRef = null;
    ref?.close();
  }

  toggleServer(serverId: string, checked: boolean): void {
    this.newServerIds.update((ids) => {
      const without = ids.filter((id) => id !== serverId);
      return checked ? [...without, serverId] : without;
    });
  }

  serverChecked(serverId: string): boolean {
    return this.newServerIds().includes(serverId);
  }

  submitCreate(): void {
    if (!this.canCreate()) return;
    this.creating.set(true);
    this.createError.set('');
    this.mcp
      .createToken(this.clusterId(), {
        name: this.newName().trim(),
        serverIds: this.newServerIds(),
        level: 'read',
        expiresInSeconds: this.newTtl(),
      })
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (created) => {
          this.creating.set(false);
          this.closeCreateDialog();
          this.createdName.set(created.name);
          this.createdExpiresAt.set(created.expiresAt);
          this.copied.set(false);
          this.copyFailed.set(false);
          // The only place the secret is kept: the one-time dialog reads it, closing clears it.
          this.secret.set(created.token);
          const secretTitle = this.translate.instant('mcp.secret.title');
          this.secretRef = this.modal.create({
            nzTitle: secretTitle,
            nzContent: this.secretTpl(),
            nzFooter: this.secretFooter(),
            // a click outside or Escape must not lose a secret that cannot be shown again
            nzMaskClosable: false,
            nzKeyboard: false,
            // the X
            nzOnCancel: () => this.closeSecret(),
          });
          labelDialog(this.secretRef, secretTitle);
          this.statusText.set(this.translate.instant('mcp.tokens.createdStatus'));
          this.load();
        },
        error: (err: unknown) => {
          this.creating.set(false);
          if (isMcpDisabledError(err)) {
            // The card removes itself; the dialog (open in its own overlay) says why and cannot
            // submit any more (`canCreate` needs `!mcpOff()`): QA-A6-F06
            this.mcpOff.set(true);
            this.createError.set(this.translate.instant('mcp.error.mcpOff'));
            this.statusText.set(this.createError());
            return;
          }
          // The cap: refresh the count so the button reflects it.
          if (mcpErrorKey(err) === 'mcp.error.tokenCap') this.load();
          this.createError.set(mcpErrorPlain(err, this.translate, 'mcp.tokens.createFailed'));
          this.statusText.set(this.createError());
        },
      });
  }

  // ---- the secret dialog ----

  async copySecret(): Promise<void> {
    const token = this.secret();
    if (!token) return;
    try {
      await navigator.clipboard.writeText(token);
      this.copied.set(true);
      this.copyFailed.set(false);
      this.statusText.set(this.translate.instant('mcp.secret.copied'));
    } catch {
      this.copied.set(false);
      this.copyFailed.set(true);
      this.statusText.set(this.translate.instant('mcp.secret.copyFailed'));
    }
  }

  async copyExample(): Promise<void> {
    try {
      await navigator.clipboard.writeText(this.clientExample());
      this.statusText.set(this.translate.instant('mcp.secret.exampleCopied'));
    } catch {
      this.statusText.set(this.translate.instant('mcp.secret.copyFailed'));
    }
  }

  /** Closing the one-time dialog (the button, the X): the secret leaves the component state. */
  closeSecret(): void {
    const ref = this.secretRef;
    this.clearSecret();
    this.focusCreateButtonAfter(ref);
  }

  private clearSecret(): void {
    this.secret.set('');
    // The dialog stays in the page while it animates out (and, when the component is destroyed
    // with the dialog open, nothing re-renders it): blank the box itself, not only the signal.
    const box = this.secretInput()?.nativeElement as HTMLInputElement | undefined;
    if (box) box.value = '';
    const ref = this.secretRef;
    this.secretRef = null;
    ref?.close();
    this.copied.set(false);
    this.copyFailed.set(false);
    this.createdName.set('');
    this.createdExpiresAt.set('');
  }

  /**
   * Focus returns to the create button once the dialog is gone. The dialog restores focus itself
   * (to whatever was focused when it opened) when its leave animation ends, which for the secret
   * dialog is the submit button of the create dialog, already removed: so this runs AFTER that
   * (`afterClose`), and at once when there is no dialog to wait for.
   */
  private focusCreateButtonAfter(ref: NzModalRef | null): void {
    const focus = (): void => (this.createButton()?.nativeElement as HTMLElement | undefined)?.focus();
    if (ref) ref.afterClose.pipe(take(1)).subscribe(focus);
    else setTimeout(focus, 0);
  }

  // ---- revoke ----

  confirmRevoke(token: McpTokenSummary): void {
    if (!this.canManage() || token.status === 'revoked') return;
    const title = this.translate.instant('mcp.tokens.revokeTitle');
    const ref = this.modal.confirm({
      nzTitle: title,
      nzContent: this.translate.instant('mcp.tokens.revokeBody', { name: escapeHtml(token.name) }),
      nzOkText: this.translate.instant('mcp.tokens.revoke'),
      nzOkDanger: true,
      nzCancelText: this.translate.instant('mcp.common.cancel'),
      nzOnOk: () => this.revoke(token),
    });
    labelDialog(ref, title);
  }

  private revoke(token: McpTokenSummary): void {
    this.mcp
      .revokeToken(this.clusterId(), token.id)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.statusText.set(this.translate.instant('mcp.tokens.revoked'));
          this.message.success(this.translate.instant('mcp.tokens.revoked'));
          this.load();
        },
        error: (err: unknown) => {
          const text = mcpErrorPlain(err, this.translate, 'mcp.tokens.revokeFailed');
          this.statusText.set(text);
          this.message.error(escapeHtml(text));
        },
      });
  }

  confirmRevokeAll(): void {
    if (!this.canRevokeAll()) return;
    const count = (this.list()?.tokens ?? []).filter((t) => t.status !== 'revoked').length;
    const title = this.translate.instant('mcp.tokens.revokeAllTitle');
    const ref = this.modal.confirm({
      nzTitle: title,
      nzContent: pluralText(this.translate, 'mcp.tokens.revokeAllBody', count),
      nzOkText: this.translate.instant('mcp.tokens.revokeAll'),
      nzOkDanger: true,
      nzCancelText: this.translate.instant('mcp.common.cancel'),
      nzOnOk: () => this.revokeAll(),
    });
    labelDialog(ref, title);
  }

  private revokeAll(): void {
    this.mcp
      .revokeAll(this.clusterId())
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (r) => {
          const text = pluralText(this.translate, 'mcp.tokens.revokedAll', r.revoked);
          this.statusText.set(text);
          this.message.success(escapeHtml(text));
          this.load();
        },
        error: (err: unknown) => {
          const text = mcpErrorPlain(err, this.translate, 'mcp.tokens.revokeFailed');
          this.statusText.set(text);
          this.message.error(escapeHtml(text));
        },
      });
  }
}
