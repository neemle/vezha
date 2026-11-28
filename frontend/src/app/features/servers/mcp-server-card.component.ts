import { Component, DestroyRef, computed, effect, inject, input, signal, untracked } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { Subscription, TimeoutError, timeout } from 'rxjs';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzInputModule } from 'ng-zorro-antd/input';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzSpinModule } from 'ng-zorro-antd/spin';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { McpApiService } from '../../core/api/mcp-api.service';
import {
  McpMode,
  McpProbeResult,
  McpServerSettings,
  McpServerSettingsUpdate,
} from '../../core/models/mcp.model';
import { escapeHtml } from '../../core/utils/escape-html';
import { isMcpDisabledError, mcpErrorPlain } from '../../core/utils/mcp-errors';
import {
  MCP_FULL_DEFAULT_MINUTES,
  MCP_MAX_ROOTS,
  parseRoots,
  validateTimeBox,
} from '../../core/utils/mcp-validation';
import {
  MCP_FULL_OFFERED_TOKEN,
  MCP_FULL_ROLES,
  MCP_GRANT_ROLES,
  MCP_MANAGE_ROLES,
  MyRole,
  explicitRoleAllows,
  roleAllows,
} from '../../core/utils/server-roles';
import { LocalDatetimePipe } from '../../shared/pipes';

/**
 * The agent answers `MCP_PROBE` within 30 s (the backend's wait); the SPA stops waiting a little
 * later and says so instead of spinning for ever. The request itself is cancelled with the card.
 */
export const MCP_PROBE_TIMEOUT_MS = 35_000;

/** The probe states the SPA has a text for (the others read `mcp.probe.stateOther`). */
const KNOWN_PROBE_STATES: readonly string[] = ['ok', 'disabled', 'unsupported_platform', 'error', 'unreadable'];

let nextCardId = 0;

/**
 * VEZHA-25 wave A (A6): the per-server MCP card of the server detail page: the mode (`off` /
 * `read`; `full` is shown as unavailable, see `MCP_FULL_OFFERED`), the cloud roots editor and the
 * probe of the host policy. It is rendered only to the roles the backend passes
 * (`MCP_MANAGE_ROLES`), and each control inside to the roles of its own gate: the mode `read` and
 * the roots need an EXPLICIT Admin or Owner membership (`MCP_GRANT_ROLES`), `full` the explicit
 * Owner (`MCP_FULL_ROLES`). A platform admin or a legacy grant holder therefore sees the settings,
 * the probe and the kill switch (`off`), nothing that grants access. The server stays the
 * authority: every 403 of the contract has a text (`mcp-errors.ts`).
 *
 * When the deployment has MCP switched off (404 `0x0010000F`) the card removes itself.
 */
@Component({
  selector: 'app-mcp-server-card',
  standalone: true,
  imports: [
    FormsModule,
    NzButtonModule,
    NzCardModule,
    NzIconModule,
    NzInputModule,
    NzSpinModule,
    NzTagModule,
    TranslateModule,
    LocalDatetimePipe,
  ],
  templateUrl: './mcp-server-card.component.html',
  styleUrl: './mcp-server-card.component.scss',
})
export class McpServerCardComponent {
  private readonly mcp = inject(McpApiService);
  private readonly message = inject(NzMessageService);
  private readonly translate = inject(TranslateService);
  private readonly destroyRef = inject(DestroyRef);
  private readonly fullOffered = inject(MCP_FULL_OFFERED_TOKEN);

  readonly clusterId = input.required<string>();
  readonly serverId = input.required<string>();
  /** The caller's `my-role` answer; null while it loads or when it cannot be read. */
  readonly me = input<MyRole | null>(null);
  /** `my-role` answered 403 although the server loaded: a legacy access-grant holder. */
  readonly grantHolder = input(false);

  readonly uid = `mcp-srv-${nextCardId++}`;
  readonly maxRoots = MCP_MAX_ROOTS;

  /** The card shows to Owner, Admin, platform admin, grant holder (the backend's ordinary ladder). */
  readonly canManage = computed(() =>
    roleAllows(this.me(), MCP_MANAGE_ROLES, this.grantHolder()),
  );
  /** Mode `read` and the roots: an explicit Admin or Owner member only. */
  readonly canGrant = computed(() => explicitRoleAllows(this.me(), MCP_GRANT_ROLES));
  /** Mode `full`: offered at all (wave C) and the explicit Owner. */
  readonly canFull = computed(
    () => this.fullOffered && explicitRoleAllows(this.me(), MCP_FULL_ROLES),
  );
  readonly fullOfferedAtAll = computed(() => this.fullOffered);

  readonly settings = signal<McpServerSettings | null>(null);
  readonly loading = signal(false);
  readonly loadError = signal('');
  /** 404 `0x0010000F`: MCP is not enabled on this deployment. */
  readonly mcpOff = signal(false);

  readonly modeChoice = signal<McpMode>('off');
  readonly rootsText = signal('');
  readonly fullMinutes = signal(MCP_FULL_DEFAULT_MINUTES);
  readonly confirmName = signal('');
  readonly saving = signal(false);
  readonly saveError = signal('');
  /** Polite live-region text: the result of the last action, for screen readers. */
  readonly statusText = signal('');

  readonly probing = signal(false);
  readonly probe = signal<McpProbeResult | null>(null);
  readonly probeError = signal('');
  private probeSub: Subscription | null = null;

  readonly rootsParse = computed(() => parseRoots(this.rootsText()));
  readonly rootsError = computed(() => {
    const err = this.rootsParse().error;
    if (!err) return '';
    const text = this.translate.instant(err.key);
    return err.line === undefined
      ? text
      : `${this.translate.instant('mcp.server.rootsLine', { line: err.line })} ${text}`;
  });
  /** The typed roots hold `/`: the whole file system, which the agent refuses in its own config (a hint, not a block). */
  readonly rootsHasFsRoot = computed(() => this.rootsParse().roots.includes('/'));
  /** "No roots" is true only of a blank editor: not while a root is being refused (the parse stops there). */
  readonly rootsBlank = computed(() => this.rootsParse().error === null && this.rootsParse().roots.length === 0);
  readonly rootsDirty = computed(() => {
    const s = this.settings();
    if (!s) return false;
    const typed = this.rootsParse().roots;
    return typed.length !== s.roots.length || typed.some((r, i) => r !== s.roots[i]);
  });
  readonly modeDirty = computed(() => {
    const s = this.settings();
    return !!s && this.modeChoice() !== s.mode;
  });

  /** Whether the form can be saved: something changed, nothing invalid, and the caller may do it. */
  readonly canSave = computed(() => {
    const s = this.settings();
    if (!s || this.saving()) return false;
    if (!this.modeDirty() && !this.rootsDirty()) return false;
    if (this.rootsParse().error) return false;
    return this.updateBody() !== null;
  });

  /** The request the form would send, or null when the caller's role does not allow it. */
  readonly updateBody = computed<McpServerSettingsUpdate | null>(() => {
    const s = this.settings();
    if (!s) return null;
    const mode = this.modeChoice();
    const rootsEdit = this.rootsDirty();
    if (mode === 'full') {
      if (!this.canFull()) return null;
      if (validateTimeBox(this.fullMinutes()) !== null) return null;
      if (this.confirmName().trim() === '') return null;
      return {
        mode,
        fullForMinutes: this.fullMinutes(),
        confirmServerName: this.confirmName(),
        ...(rootsEdit ? { roots: this.rootsParse().roots } : {}),
      };
    }
    if (mode === 'read') {
      if (!this.canGrant()) return null;
      return { mode, ...(rootsEdit ? { roots: this.rootsParse().roots } : {}) };
    }
    // `off` without roots is the kill switch (any manager); `off` with roots edits them (a grant).
    if (rootsEdit) {
      return this.canGrant() ? { mode, roots: this.rootsParse().roots } : null;
    }
    return this.canManage() ? { mode } : null;
  });

  /** Effective mode the next call sees (a `full` past its time box is `read`). */
  readonly fullExpired = computed(() => {
    const s = this.settings();
    return !!s && s.mode === 'full' && !s.fullActive;
  });

  private loadRequested = false;

  constructor() {
    // Nothing is asked of the backend until the caller is known to be a role it answers (a Viewer
    // would only get the 403 `0x00100017`): the first time `canManage` turns true, load once.
    effect(() => {
      if (this.canManage() && !this.loadRequested) {
        this.loadRequested = true;
        untracked(() => this.load());
      }
    });
    this.destroyRef.onDestroy(() => this.probeSub?.unsubscribe());
  }

  load(): void {
    this.loading.set(true);
    this.loadError.set('');
    this.mcp
      .getServerSettings(this.clusterId(), this.serverId())
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (s) => {
          this.loading.set(false);
          this.adopt(s);
        },
        error: (err: unknown) => {
          this.loading.set(false);
          if (isMcpDisabledError(err)) {
            this.mcpOff.set(true);
            return;
          }
          this.loadError.set(mcpErrorPlain(err, this.translate, 'mcp.server.loadFailed'));
        },
      });
  }

  private adopt(s: McpServerSettings): void {
    this.settings.set(s);
    this.modeChoice.set(s.mode);
    this.rootsText.set(s.roots.join('\n'));
    this.confirmName.set('');
    this.fullMinutes.set(MCP_FULL_DEFAULT_MINUTES);
  }

  onRootsInput(value: string): void {
    this.rootsText.set(value);
    // the red message of a failed save is about what was typed before: editing retires it
    this.saveError.set('');
  }

  /** Time box or confirmation name edited: the message of a failed save is retired too. */
  onFullInput(): void {
    this.saveError.set('');
  }

  chooseMode(mode: McpMode): void {
    this.modeChoice.set(mode);
    this.saveError.set('');
  }

  /** Whether a mode radio is enabled for this caller (the server decides in the end). */
  modeEnabled(mode: McpMode): boolean {
    if (mode === 'off') return this.canManage();
    if (mode === 'read') return this.canGrant();
    return this.canFull();
  }

  save(): void {
    const body = this.updateBody();
    if (!body || !this.canSave()) return;
    this.saving.set(true);
    this.saveError.set('');
    this.mcp
      .putServerSettings(this.clusterId(), this.serverId(), body)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (s) => {
          this.saving.set(false);
          this.adopt(s);
          this.statusText.set(this.translate.instant('mcp.server.saved'));
          this.message.success(this.translate.instant('mcp.server.saved'));
        },
        error: (err: unknown) => {
          this.saving.set(false);
          if (isMcpDisabledError(err)) {
            this.mcpOff.set(true);
            return;
          }
          const text = mcpErrorPlain(err, this.translate, 'mcp.server.saveFailed');
          // inline: plain text, Angular escapes it; the toast binds a string as HTML: escaped
          this.saveError.set(text);
          this.statusText.set(text);
          this.message.error(escapeHtml(text));
        },
      });
  }

  runProbe(): void {
    if (this.probing() || !this.canManage()) return;
    this.probing.set(true);
    this.probe.set(null);
    this.probeError.set('');
    this.probeSub?.unsubscribe();
    this.probeSub = this.mcp
      .probe(this.clusterId(), this.serverId())
      .pipe(timeout({ first: MCP_PROBE_TIMEOUT_MS }), takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (result) => {
          this.probing.set(false);
          this.probe.set(result);
          this.statusText.set(this.translate.instant('mcp.probe.done'));
        },
        error: (err: unknown) => {
          this.probing.set(false);
          const text =
            err instanceof TimeoutError
              ? this.translate.instant('mcp.probe.timeout')
              : mcpErrorPlain(err, this.translate, 'mcp.probe.failed');
          this.probeError.set(text);
          this.statusText.set(text);
        },
      });
  }

  /** Whether the probe's counts are shown (the agent answered `ok`). */
  probeOk(): boolean {
    return this.probe()?.state === 'ok';
  }

  /** The text key of a probe state; a state this version does not know reads one localized sentence. */
  probeStateKey(state: McpProbeResult['state']): string {
    return KNOWN_PROBE_STATES.includes(state) ? `mcp.probe.state.${state}` : 'mcp.probe.stateOther';
  }

  /** The `mcp_fs_<word>` the agent sent, when it is one; anything else is never shown. */
  probeReasonWord(p: McpProbeResult): string | null {
    return p.reason !== null && /^mcp_fs_[a-z0-9_]{1,40}$/.test(p.reason) ? p.reason : null;
  }
}
