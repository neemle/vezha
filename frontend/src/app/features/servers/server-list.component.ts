import {
  Component, computed, inject, signal, OnInit, OnChanges, OnDestroy, SimpleChanges, input,
} from '@angular/core';
import { Subscription, finalize } from 'rxjs';
import { Router } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzTableModule } from 'ng-zorro-antd/table';
import { NzInputModule } from 'ng-zorro-antd/input';
import { NzModalService } from 'ng-zorro-antd/modal';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzDropDownModule } from 'ng-zorro-antd/dropdown';
import { NzMenuModule } from 'ng-zorro-antd/menu';
import { NzAlertModule } from 'ng-zorro-antd/alert';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent, IngestStateComponent } from '../../shared/components';
import { RelativeTimePipe, LocalDatetimePipe } from '../../shared/pipes';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import { JoinCodeTracker } from '../../core/api/join-code-tracker.service';
import { Server, OtpResponse } from '../../core/models/server.model';
import { grpcEndpoint } from '../../core/utils/grpc-endpoint';
import { enrolmentCommand } from '../../core/utils/enrolment-command';
import {
  focusDialogControl,
  guardDialogMotion,
  labelConfirmDialog,
  prefersReducedMotion,
} from '../../core/utils/dialog-a11y';
import { escapeHtml, escapedApiError } from '../../core/utils/escape-html';
import {
  INGEST_KIND_RANK,
  ingestKindOf,
  isIngesting,
  type IngestKind,
} from '../../core/utils/server-ingest';
import {
  isGrantHolderAnswer,
  MyRole,
  OTP_MINT_ROLES,
  REMOTE_CONTROL_ROLES,
  roleAllows,
  SERVER_ADMIN_ROLES,
} from '../../core/utils/server-roles';

/** What a code is for: the cluster (a join code) or one server (a reconnect code). */
type CodeTarget = { kind: 'join' } | { kind: 'reconnect'; serverId: string };

@Component({
  selector: 'app-server-list',
  standalone: true,
  imports: [
    FormsModule,
    NzCardModule,
    NzButtonModule,
    NzIconModule,
    NzTagModule,
    NzTableModule,
    NzInputModule,
    NzDropDownModule,
    NzMenuModule,
    NzAlertModule,
    TranslateModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    IngestStateComponent,
    RelativeTimePipe,
    LocalDatetimePipe,
  ],
  templateUrl: './server-list.component.html',
  styleUrl: './server-list.component.scss',
})
export class ServerListComponent implements OnInit, OnChanges, OnDestroy {
  private readonly serverService = inject(ServerService);
  private readonly clusterService = inject(ClusterService);
  private readonly router = inject(Router);
  private readonly message = inject(NzMessageService);
  private readonly modal = inject(NzModalService);
  private readonly translate = inject(TranslateService);
  private readonly joinCodes = inject(JoinCodeTracker);

  readonly id = input.required<string>();

  readonly servers = signal<Server[]>([]);
  readonly loading = signal(false);
  readonly errorMessage = signal('');
  readonly otpResult = signal<OtpResponse | null>(null);
  /** The cluster a code mint (join or reconnect) is in flight for, null when none is. One mint at a time
   *  per page (E-UX2, F-2 of the E-UX1 QA): a second click on a code that does not exist yet used to send
   *  a second mint that voided the first, and when the two answers crossed the card showed the voided
   *  code. While it is set, the button is disabled and a repeated call does nothing. */
  private readonly mintInFlight = signal<{ clusterId: string; target: CodeTarget } | null>(null);
  readonly minting = computed(() => this.mintInFlight()?.clusterId === this.id());
  /** The card shows the very code that the mint in flight is about to replace (a join code for a join
   *  mint, the code of the same server for a reconnect mint): it is not drawn (it is, or will be,
   *  voided), only a line that says a new code is being made. A mint of the OTHER kind does not touch
   *  the code on the card (two tables, two kinds of code: E-UX3, Q3), so that code stays drawn. */
  readonly replacingCode = computed(() => {
    const mint = this.mintInFlight();
    const card = this.otpResult();
    if (!this.minting() || mint === null || card === null) return false;
    return mint.target.kind === 'join'
      ? card.serverId == null
      : card.serverId === mint.target.serverId;
  });
  /** The join code on the card voided another one that was still valid (the server said so). */
  readonly otpVoidedExpiry = computed<string | null>(() => {
    const result = this.otpResult();
    return result?.serverId == null && result?.replacedPrevious === true
      ? (result.previousExpiresAt ?? '')
      : null;
  });

  /** The caller's role in this cluster (`my-role`), null while it loads and when it cannot be
   *  read, so every gated control is hidden (fail closed) until it is known (VEZHA-227).
   *  The backend stays the authority; the gates below only keep a Viewer or Manager from
   *  clicking into a 403. */
  private readonly myRole = signal<MyRole | null>(null);
  /** `my-role` answered 403: not owner, not member, not platform admin. The only caller who
   *  still reaches this page is a legacy access-grant holder, whom the backend ranks as Owner
   *  (`get_caller_cluster_role_db`, TASK-039-J), so it lets them mint. */
  private readonly myRoleForbidden = signal(false);
  /** The server list of this cluster loaded: the caller has access to the cluster. */
  private readonly accessConfirmed = signal(false);

  /** The role lists and the grant-holder rule live in core/utils/server-roles.ts (VEZHA-217). */
  private roleAllows(roles: readonly string[]): boolean {
    return roleAllows(this.myRole(), roles, this.myRoleForbidden() && this.accessConfirmed());
  }

  /** Join OTP button and reconnect OTP menu item. */
  readonly canMintOtp = computed(() => this.roleAllows(OTP_MINT_ROLES));
  /** Pause / resume, agent upgrade (menu item and the tag of the version column) and delete:
   *  the backend's Admin gate `require_server_cluster_admin_db` (VEZHA-227). */
  readonly canAdminServers = computed(() => this.roleAllows(SERVER_ADMIN_ROLES));
  /** Terminal and Remote Desktop menu items (the licence modal stays for those who see them). */
  readonly canRemoteControl = computed(() => this.roleAllows(REMOTE_CONTROL_ROLES));

  private roleSub: Subscription | null = null;
  private serversSub: Subscription | null = null;

  /** Pre-computed CLI command the operator runs on the server being
   *  enrolled. Shape differs between first-join and reconnect because
   *  the agent needs `--cluster-id` on join but `--server-id` on
   *  reconnect (it already has the cluster association). Distinguished
   *  via OtpResponse.serverId (populated only for the reconnect flow). */
  joinCommand(otp: OtpResponse): string {
    // VEZHA-232: --endpoint and --ingress-endpoint come from the same source as the Agent page;
    // without them a self-hosted agent would use the CLI default grpc.app.vezha.io.
    // VEZHA-208 E-UX1 (finding 8): the code goes in VEZHA_OTP, not in `--otp` (the agent calls that
    // flag DEPRECATED: it shows in the process list and the shell history of every local user).
    return enrolmentCommand({
      target: otp.serverId
        ? { kind: 'reconnect', serverId: otp.serverId }
        : { kind: 'join', clusterId: this.id() },
      otp: otp.otp,
      endpoint: grpcEndpoint(),
    });
  }

  async copyJoinCommand(otp: OtpResponse): Promise<void> {
    const cmd = this.joinCommand(otp);
    try {
      await navigator.clipboard.writeText(cmd);
      this.message.success('Command copied to clipboard');
    } catch {
      this.message.error('Clipboard access denied');
    }
  }

  searchTerm = '';
  private searchTimeout: ReturnType<typeof setTimeout> | null = null;

  readonly sortByName = (a: Server, b: Server): number => (a.name ?? '').localeCompare(b.name ?? '');
  readonly sortByHostname = (a: Server, b: Server): number => a.hostname.localeCompare(b.hostname);
  readonly sortByOs = (a: Server, b: Server): number => a.os.localeCompare(b.os);
  readonly sortByIngestMode = (a: Server, b: Server): number =>
    INGEST_KIND_RANK[ingestKindOf(a)] - INGEST_KIND_RANK[ingestKindOf(b)];

  /** True while the server's telemetry is taken (the Running tag is drawn only then). */
  isIngesting(server: Server): boolean {
    return isIngesting(server);
  }

  ingestKind(server: Server): IngestKind {
    return ingestKindOf(server);
  }
  readonly sortByCreatedAt = (a: Server, b: Server): number => a.createdAt.localeCompare(b.createdAt);

  ngOnInit(): void {
    this.loadMyRole();
    this.loadServers();
  }

  /** The route `clusters/:id/servers` reuses this instance when only `:id` changes: drop what
   *  belonged to the previous cluster (its role, its servers, its OTP) and load the new one's. */
  ngOnChanges(changes: SimpleChanges): void {
    const idChange = changes['id'];
    if (idChange && !idChange.firstChange) {
      this.myRole.set(null);
      this.myRoleForbidden.set(false);
      this.accessConfirmed.set(false);
      this.servers.set([]);
      this.otpResult.set(null);
      this.loadMyRole();
      this.loadServers();
    }
  }

  ngOnDestroy(): void {
    this.roleSub?.unsubscribe();
    this.serversSub?.unsubscribe();
    if (this.searchTimeout) {
      clearTimeout(this.searchTimeout);
    }
  }

  navigateToDetail(serverId: string): void {
    void this.router.navigate(['/clusters', this.id(), 'servers', serverId]);
  }

  navigateToLiveView(serverId: string): void {
    void this.router.navigate(['/clusters', this.id(), 'servers', serverId, 'live-view']);
  }

  hasLicense720(server: Server): boolean {
    return server.effectiveLicenseLevel === '720'
      || server.effectiveLicenseLevel === 'Total';
  }

  onGatedAction(server: Server, action: 'processes' | 'terminal' | 'vnc'): void {
    if (!this.hasLicense720(server)) {
      this.showLicenseRequiredModal(action);
      return;
    }
    void this.router.navigate(['/clusters', this.id(), 'servers', server.id, action]);
  }

  onSearch(): void {
    if (this.searchTimeout) {
      clearTimeout(this.searchTimeout);
    }
    this.searchTimeout = setTimeout(() => this.loadServers(), 300);
  }

  togglePause(server: Server): void {
    this.serverService.togglePause(this.id(), server.id, { platformPaused: !server.platformPaused }).subscribe({
      next: () => {
        this.message.success(server.platformPaused ? 'Server unpaused' : 'Server paused');
        this.loadServers();
      },
      error: (err: unknown) => {
        if (err instanceof HttpErrorResponse) {
          this.message.error(escapedApiError(err.error, 'Failed to toggle pause'));
        }
      },
    });
  }

  isAgentOutdated(server: Server): boolean {
    return (
      server.agentVersion !== null
      && server.agentVersion !== ''
      && server.latestAgentVersion !== ''
      && server.agentVersion !== server.latestAgentVersion
    );
  }

  upgradeAgent(server: Server): void {
    this.modal.confirm({
      nzTitle: 'Upgrade Agent',
      // VEZHA-169: nz-modal renders a string `nzContent` as HTML, and the server name, hostname
      // and agent version are text the agent sent: escape every one of them.
      nzContent: `Upgrade agent on "${escapeHtml(server.name || server.hostname)}" from `
        + `${escapeHtml(server.agentVersion ?? 'unknown')} to ${escapeHtml(server.latestAgentVersion)}? `
        + 'The agent will download the new binary, verify its checksum, and restart.',
      nzOkText: 'Upgrade',
      nzOnOk: () => {
        this.serverService.upgradeAgent(this.id(), server.id).subscribe({
          next: () => {
            this.message.success('Upgrade started');
          },
          error: (err: unknown) => {
            if (err instanceof HttpErrorResponse) {
              this.message.error(escapedApiError(err.error, 'Failed to start upgrade'));
            }
          },
        });
      },
    });
  }

  confirmDelete(server: Server): void {
    this.modal.confirm({
      nzTitle: 'Delete Server',
      // VEZHA-169: a string `nzContent` is rendered as HTML (see upgradeAgent)
      nzContent: `Are you sure you want to delete "${escapeHtml(server.name || server.hostname)}"? This cannot be undone.`,
      nzOkText: 'Delete',
      nzOkDanger: true,
      nzOnOk: () => this.deleteServer(server.id),
    });
  }

  /**
   * VEZHA-208 E-UX1 (finding 7): a cluster holds ONE outstanding join code, so a second mint voids
   * the first (an agent that has not used it yet is refused). When this browser knows of a code that
   * is still alive, the operator is asked first; the question shows its age and expiry, never the code.
   */
  generateJoinOtp(): void {
    if (this.minting()) return;
    const clusterId = this.id();
    const outstanding = this.joinCodes.outstanding(clusterId);
    if (outstanding === null) {
      this.mintJoinOtp();
      return;
    }
    const now = Date.now();
    const ageSeconds = Math.max(0, Math.floor((now - outstanding.mintedAt) / 1000));
    const ref = this.modal.confirm({
      nzTitle: this.translate.instant('servers.voidJoinCode.title'),
      nzContent: this.translate.instant('servers.voidJoinCode.body', {
        minutes: Math.floor(ageSeconds / 60),
        seconds: ageSeconds % 60,
        until: new Date(outstanding.expiresAt).toLocaleTimeString(),
      }),
      nzOkText: this.translate.instant('servers.voidJoinCode.confirm'),
      nzOkDanger: true,
      nzCancelText: this.translate.instant('common.cancel'),
      // the focus starts on the safe answer (Cancel); the dialog has a name and a description (QA3-6)
      nzAutofocus: 'cancel',
      nzNoAnimation: prefersReducedMotion(),
      nzOnOk: () => this.mintJoinOtp(),
    });
    labelConfirmDialog(ref);
    guardDialogMotion(ref);
    focusDialogControl(ref, '[cdkfocusinitial]');
  }

  private mintJoinOtp(): void {
    if (this.minting()) return;
    const clusterId = this.id();
    this.mintInFlight.set({ clusterId, target: { kind: 'join' } });
    this.serverService.generateJoinOtp(clusterId).pipe(finalize(() => this.endMint(clusterId))).subscribe({
      next: (result) => {
        this.joinCodes.remember(clusterId, result.expiresAt);
        // the card belongs to the cluster the page shows now: an answer that arrives after the page
        // moved to another cluster is remembered (it voided a code) but not drawn. A join code is the
        // card of the join kind whatever the answer carries: never a `serverId` on it.
        if (clusterId === this.id()) this.otpResult.set({ ...result, serverId: undefined });
      },
      error: (err: unknown) => {
        if (err instanceof HttpErrorResponse) {
          this.message.error(escapedApiError(err.error, 'Failed to generate OTP'));
        }
      },
    });
  }

  /** The mint for `clusterId` is over (answered, failed or cancelled): the next one may start. */
  private endMint(clusterId: string): void {
    if (this.mintInFlight()?.clusterId === clusterId) this.mintInFlight.set(null);
  }

  generateReconnectOtp(serverId: string): void {
    if (this.minting()) return;
    const clusterId = this.id();
    this.mintInFlight.set({ clusterId, target: { kind: 'reconnect', serverId } });
    this.serverService
      .generateReconnectOtp(clusterId, serverId)
      .pipe(finalize(() => this.endMint(clusterId)))
      .subscribe({
        next: (result) => {
          // E-UX3 (Q2): the card is what the page ASKED for, not what the answer says. This is a
          // reconnect code of this row's server whether or not the answer names the server (the real
          // backend did not, until E-UX3): a join command for it is refused by the enrolment service.
          if (clusterId === this.id()) this.otpResult.set({ ...result, serverId });
        },
        error: (err: unknown) => {
          if (err instanceof HttpErrorResponse) {
            this.message.error(escapedApiError(err.error, 'Failed to generate reconnect OTP'));
          }
        },
      });
  }

  private showLicenseRequiredModal(feature: string): void {
    const labels: Record<string, string> = {
      processes: 'Process Monitoring',
      terminal: 'Terminal Access',
      vnc: 'Remote Desktop',
    };
    this.modal.info({
      nzTitle: 'License Upgrade Required',
      nzContent: `"${labels[feature]}" requires a Level 720 or higher license. `
        + 'Please upgrade your license to access this feature.',
      nzOkText: 'OK',
    });
  }

  private deleteServer(id: string): void {
    this.serverService.delete(this.id(), id).subscribe({
      next: () => {
        this.message.success('Server deleted');
        this.loadServers();
      },
      error: (err: unknown) => {
        if (err instanceof HttpErrorResponse) {
          this.message.error(escapedApiError(err.error, 'Failed to delete server'));
        }
      },
    });
  }

  private loadMyRole(): void {
    this.roleSub?.unsubscribe();
    this.roleSub = this.clusterService.getMyRole(this.id()).subscribe({
      next: (result) => {
        this.myRoleForbidden.set(false);
        this.myRole.set(result);
      },
      error: (err: unknown) => {
        this.myRole.set(null);
        this.myRoleForbidden.set(isGrantHolderAnswer(err));
      },
    });
  }

  private loadServers(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    // an answer of a previous load (another cluster, an older search) must not land after this one
    this.serversSub?.unsubscribe();
    this.serversSub = this.serverService.getByCluster(this.id(), this.searchTerm || undefined).subscribe({
      next: (servers) => {
        this.accessConfirmed.set(true);
        this.servers.set(servers);
        this.loading.set(false);
      },
      error: (err: unknown) => {
        this.loading.set(false);
        if (err instanceof HttpErrorResponse) {
          this.errorMessage.set(`Failed to load servers: ${err.statusText}`);
        } else {
          this.errorMessage.set('Failed to load servers.');
        }
      },
    });
  }
}
