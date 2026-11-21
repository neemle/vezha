import {
  Component, computed, inject, signal, OnInit, OnChanges, OnDestroy, SimpleChanges, input,
} from '@angular/core';
import { Subscription } from 'rxjs';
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
import { TranslateModule } from '@ngx-translate/core';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
import { RelativeTimePipe, LocalDatetimePipe } from '../../shared/pipes';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import { Server, OtpResponse } from '../../core/models/server.model';
import { getApiErrorMessage } from '../../core/utils/type-guards';
import { grpcEndpoint } from '../../core/utils/grpc-endpoint';

/** Cluster roles that may mint a join / reconnect OTP: Admin and above on the ladder
 *  Owner > Admin > Manager > Viewer. Mirrors `OTP_MINT_MIN_ROLE = "Admin"` (VEZHA-197); a
 *  product decision to let Managers mint is a change of that constant AND this list. */
const OTP_MINT_ROLES: readonly string[] = ['Owner', 'Admin'];

/** Cluster roles that may pause / resume a server, start an agent upgrade or delete a server
 *  (VEZHA-227). Mirrors `require_server_cluster_admin_db` (and its in-memory twin) behind
 *  `pause_server`, `upgrade_agent` and `delete_server` in rust-backend main.rs: rank
 *  `<= cluster_role_rank("Admin")`, i.e. Owner or Admin, platform admins always pass. A separate
 *  list from `OTP_MINT_ROLES` on purpose: the backend has two gates (a hard-coded Admin there,
 *  `OTP_MINT_MIN_ROLE` for the OTP routes) that can move independently. */
const SERVER_ADMIN_ROLES: readonly string[] = ['Owner', 'Admin'];

/** Cluster roles that may open the Terminal and Remote Desktop tunnels (VEZHA-227). Mirrors
 *  `verify_server_admin_access` in main.rs (`cluster_role_rank("Admin")`, code 0x000B0009, "Admin
 *  or Owner role required for remote-control sessions") behind `ws_terminal` and `ws_vnc`: Owner
 *  or Admin, platform admins always pass, grant holders count as Owner. A third list on purpose:
 *  it is a third backend gate. Processes and Live View are NOT in this family: their route
 *  (`live-telemetry`) only needs membership, so those items stay visible to every role. */
const REMOTE_CONTROL_ROLES: readonly string[] = ['Owner', 'Admin'];

interface MyRole {
  role: string | null;
  isPlatformAdmin: boolean;
}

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
    TranslateModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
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

  readonly id = input.required<string>();

  readonly servers = signal<Server[]>([]);
  readonly loading = signal(false);
  readonly errorMessage = signal('');
  readonly otpResult = signal<OtpResponse | null>(null);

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

  private roleAllows(roles: readonly string[]): boolean {
    const mine = this.myRole();
    if (mine !== null && (mine.isPlatformAdmin || (mine.role !== null && roles.includes(mine.role)))) {
      return true;
    }
    return this.myRoleForbidden() && this.accessConfirmed();
  }

  /** Join OTP button and reconnect OTP menu item. */
  readonly canMintOtp = computed(() => this.roleAllows(OTP_MINT_ROLES));
  /** Pause / resume, agent upgrade (menu item and the tag of the version column) and delete. */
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
    const endpoint = grpcEndpoint();
    const endpoints = ` \\\n  --endpoint ${endpoint} \\\n  --ingress-endpoint ${endpoint}`;
    if (otp.serverId) {
      return `vezha-agent reconnect \\\n  --server-id ${otp.serverId} \\\n  --otp ${otp.otp}${endpoints}`;
    }
    return `vezha-agent join \\\n  --cluster-id ${this.id()} \\\n  --otp ${otp.otp}${endpoints}`;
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
  readonly sortByIngestMode = (a: Server, b: Server): number => a.ingestMode.localeCompare(b.ingestMode);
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
          this.message.error(getApiErrorMessage(err.error, 'Failed to toggle pause'));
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
      nzContent: `Upgrade agent on "${server.name || server.hostname}" from `
        + `${server.agentVersion ?? 'unknown'} to ${server.latestAgentVersion}? `
        + 'The agent will download the new binary, verify its checksum, and restart.',
      nzOkText: 'Upgrade',
      nzOnOk: () => {
        this.serverService.upgradeAgent(this.id(), server.id).subscribe({
          next: () => {
            this.message.success('Upgrade started');
          },
          error: (err: unknown) => {
            if (err instanceof HttpErrorResponse) {
              this.message.error(getApiErrorMessage(err.error, 'Failed to start upgrade'));
            }
          },
        });
      },
    });
  }

  confirmDelete(server: Server): void {
    this.modal.confirm({
      nzTitle: 'Delete Server',
      nzContent: `Are you sure you want to delete "${server.name || server.hostname}"? This cannot be undone.`,
      nzOkText: 'Delete',
      nzOkDanger: true,
      nzOnOk: () => this.deleteServer(server.id),
    });
  }

  generateJoinOtp(): void {
    this.serverService.generateJoinOtp(this.id()).subscribe({
      next: (result) => {
        this.otpResult.set(result);
      },
      error: (err: unknown) => {
        if (err instanceof HttpErrorResponse) {
          this.message.error(getApiErrorMessage(err.error, 'Failed to generate OTP'));
        }
      },
    });
  }

  generateReconnectOtp(serverId: string): void {
    this.serverService.generateReconnectOtp(this.id(), serverId).subscribe({
      next: (result) => {
        this.otpResult.set(result);
      },
      error: (err: unknown) => {
        if (err instanceof HttpErrorResponse) {
          this.message.error(getApiErrorMessage(err.error, 'Failed to generate reconnect OTP'));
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
          this.message.error(getApiErrorMessage(err.error, 'Failed to delete server'));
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
        this.myRoleForbidden.set(err instanceof HttpErrorResponse && err.status === 403);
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
