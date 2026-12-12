import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, ComponentRef } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter, Router } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError, Subject } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import en from '../../../../public/assets/i18n/en.json';
import uk from '../../../../public/assets/i18n/uk.json';
import { ServerListComponent } from './server-list.component';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import { Server, OtpResponse } from '../../core/models/server.model';

describe('ServerListComponent', () => {
  let component: ServerListComponent;
  let fixture: ComponentFixture<ServerListComponent>;
  let componentRef: ComponentRef<ServerListComponent>;
  let serverServiceSpy: any;
  let clusterServiceSpy: any;
  let messageSpy: any;
  let modalSpy: any;
  let router: Router;

  const mockServers: Server[] = [
    {
      id: 'server-1',
      clusterId: 'cluster-1',
      name: 'web-01',
      hostname: 'web-01.example.com',
      os: 'Linux',
      pinnedIp: '10.0.0.1',
      platformPaused: false,
      ingestMode: 'Active',
      createdAt: '2024-01-01T00:00:00Z',
      effectiveLicenseLevel: '360',
      alias: null,
      agentVersion: '0.2.0',
      latestAgentVersion: '0.2.0',
      arch: 'x86_64',
      lastIp: '10.0.0.1',
    },
  ];

  const mockOtp: OtpResponse = {
    otp: '123456',
    expiresAt: '2024-01-01T01:00:00Z',
  };

  beforeEach(async () => {
    serverServiceSpy = {
      getByCluster: vi.fn(),
      generateJoinOtp: vi.fn(),
      generateReconnectOtp: vi.fn(),
    };
    clusterServiceSpy = {
      getMyRole: vi.fn().mockReturnValue(of({ role: 'Owner', isPlatformAdmin: false })),
    };
    messageSpy = { success: vi.fn(), error: vi.fn() };
    modalSpy = { confirm: vi.fn(), info: vi.fn() };
    serverServiceSpy.getByCluster.mockReturnValue(of(mockServers));

    await TestBed.configureTestingModule({
      imports: [ServerListComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: ServerService, useValue: serverServiceSpy },
        { provide: ClusterService, useValue: clusterServiceSpy },
        { provide: NzMessageService, useValue: messageSpy },
        { provide: NzModalService, useValue: modalSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(ServerListComponent);
    component = fixture.componentInstance;
    componentRef = fixture.componentRef;
    router = TestBed.inject(Router);

    componentRef.setInput('id', 'cluster-1');
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should load servers on init', () => {
    component.ngOnInit();
    expect(serverServiceSpy.getByCluster).toHaveBeenCalledWith('cluster-1', undefined);
    expect(component.servers()).toEqual(mockServers);
    expect(component.loading()).toBe(false);
  });

  it('should handle server loading error with HttpErrorResponse', () => {
    const httpError = new HttpErrorResponse({ status: 500, statusText: 'Error' });
    serverServiceSpy.getByCluster.mockReturnValue(throwError(() => httpError));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load servers: Error');
    expect(component.loading()).toBe(false);
  });

  it('should handle server loading error with generic error', () => {
    serverServiceSpy.getByCluster.mockReturnValue(throwError(() => new Error('fail')));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load servers.');
  });

  it('should navigate to server detail', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.navigateToDetail('server-1');
    expect(router.navigate).toHaveBeenCalledWith(['/clusters', 'cluster-1', 'servers', 'server-1']);
  });

  it('should navigate to live view', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));

    component.navigateToLiveView('server-1');

    expect(router.navigate).toHaveBeenCalledWith(['/clusters', 'cluster-1', 'servers', 'server-1', 'live-view']);
  });

  it('should generate join OTP', () => {
    serverServiceSpy.generateJoinOtp.mockReturnValue(of(mockOtp));

    component.generateJoinOtp();

    expect(serverServiceSpy.generateJoinOtp).toHaveBeenCalledWith('cluster-1');
    expect(component.otpResult()).toEqual(mockOtp);
  });

  it('should handle join OTP generation error', () => {
    const httpError = new HttpErrorResponse({
      error: { error: 'Rate limited' },
      status: 429,
      statusText: 'Too Many Requests',
    });
    serverServiceSpy.generateJoinOtp.mockReturnValue(throwError(() => httpError));

    component.generateJoinOtp();

    expect(messageSpy.error).toHaveBeenCalledWith('Rate limited');
  });

  it('should generate reconnect OTP', () => {
    serverServiceSpy.generateReconnectOtp.mockReturnValue(of(mockOtp));

    component.generateReconnectOtp('server-1');

    expect(serverServiceSpy.generateReconnectOtp).toHaveBeenCalledWith('cluster-1', 'server-1');
    // E-UX3 (Q2): the card is the reconnect card of the server that was asked about, whatever the answer says
    expect(component.otpResult()).toEqual({ ...mockOtp, serverId: 'server-1' });
  });

  it('should handle reconnect OTP error', () => {
    const httpError = new HttpErrorResponse({
      error: { error: 'Server not found' },
      status: 404,
      statusText: 'Not Found',
    });
    serverServiceSpy.generateReconnectOtp.mockReturnValue(throwError(() => httpError));

    component.generateReconnectOtp('server-1');

    expect(messageSpy.error).toHaveBeenCalledWith('Server not found');
  });

  // VEZHA-23 N-F4: the toast is rendered as HTML by ng-zorro, so backend text (which can echo a
  // name another user controls) and the status text fallback reach it escaped.
  // Planted failure: pass getApiErrorMessage's raw result to message.error in generateReconnectOtp.
  it('shows hostile backend text escaped in the OTP error toasts', () => {
    const body = { error: '<script>alert(1)</script> "x"' };
    serverServiceSpy.generateReconnectOtp.mockReturnValue(
      throwError(() => new HttpErrorResponse({ error: body, status: 400, statusText: 'Bad' })),
    );
    component.generateReconnectOtp('server-1');
    expect(messageSpy.error).toHaveBeenLastCalledWith('&lt;script&gt;alert(1)&lt;/script&gt; &quot;x&quot;');

    serverServiceSpy.generateJoinOtp.mockReturnValue(
      throwError(() => new HttpErrorResponse({ error: '<i>not json</i>', status: 502, statusText: 'Bad' })),
    );
    component.generateJoinOtp();
    // a body without an `error` field falls back to the fixed text, which is escaped as well
    expect(messageSpy.error).toHaveBeenLastCalledWith('Failed to generate OTP');
    expect(messageSpy.error.mock.calls.flat().join('')).not.toMatch(/[<>"']/);
  });

  it('should show license modal for gated action when license below 720', () => {
    const server = mockServers[0];
    component.onGatedAction(server, 'processes');
    expect(modalSpy.info).toHaveBeenCalledWith(
      expect.objectContaining({ nzTitle: 'License Upgrade Required' }),
    );
  });

  it('should navigate for gated action when license is 720+', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    const server = { ...mockServers[0], effectiveLicenseLevel: '720' };
    component.onGatedAction(server, 'processes');
    expect(router.navigate).toHaveBeenCalledWith(['/clusters', 'cluster-1', 'servers', 'server-1', 'processes']);
  });

  it('should return true for hasLicense720 with Total license', () => {
    const server = { ...mockServers[0], effectiveLicenseLevel: 'Total' };
    expect(component.hasLicense720(server)).toBe(true);
  });

  it('should return false for hasLicense720 with 360 license', () => {
    expect(component.hasLicense720(mockServers[0])).toBe(false);
  });

  it('should handle empty server list', () => {
    serverServiceSpy.getByCluster.mockReturnValue(of([]));
    component.ngOnInit();
    expect(component.servers()).toEqual([]);
  });

  // VEZHA-227: the join and reconnect OTP controls follow the backend gate of VEZHA-197
  // (`OTP_MINT_MIN_ROLE` = Admin; platform admins and owners pass; a grant holder without a
  // member row ranks as Owner). Rendered through the real template, so a control that loses
  // its `@if (canMintOtp())` fails here.
  describe('OTP controls by cluster role (VEZHA-227)', () => {
    const JOIN_LABEL = 'servers.generateOtp';
    const RECONNECT_LABEL = 'servers.reconnectOtp';

    async function render(): Promise<void> {
      fixture.detectChanges();
      await fixture.whenStable();
      fixture.detectChanges();
    }

    function joinButtonShown(): boolean {
      const buttons: HTMLButtonElement[] = Array.from(
        fixture.nativeElement.querySelectorAll('.page-header button'),
      );
      return buttons.some((b) => (b.textContent ?? '').includes(JOIN_LABEL));
    }

    async function reconnectItemShown(): Promise<boolean> {
      const trigger: HTMLButtonElement | null =
        fixture.nativeElement.querySelector('button[nz-dropdown]');
      expect(trigger).not.toBeNull();
      trigger!.click();
      fixture.detectChanges();
      // nz-dropdown opens its overlay behind an auditTime(150)
      await new Promise((resolve) => setTimeout(resolve, 250));
      fixture.detectChanges();
      await fixture.whenStable();
      // the menu is rendered in the overlay container, outside the fixture element
      const menu = document.body.textContent ?? '';
      // sanity: the menu really opened (an always-visible item is in it)
      expect(menu).toContain('servers.liveView');
      return menu.includes(RECONNECT_LABEL);
    }

    async function expectControls(shown: boolean): Promise<void> {
      await render();
      expect(joinButtonShown()).toBe(shown);
      expect(await reconnectItemShown()).toBe(shown);
    }

    const roleCases: {
      name: string;
      reply: { role: string | null; isPlatformAdmin: boolean };
      shown: boolean;
    }[] = [
      { name: 'Viewer', reply: { role: 'Viewer', isPlatformAdmin: false }, shown: false },
      { name: 'Manager', reply: { role: 'Manager', isPlatformAdmin: false }, shown: false },
      { name: 'Admin', reply: { role: 'Admin', isPlatformAdmin: false }, shown: true },
      { name: 'Owner', reply: { role: 'Owner', isPlatformAdmin: false }, shown: true },
      // a platform admin who is not a member: my-role answers role null + isPlatformAdmin
      { name: 'platform admin without a member row', reply: { role: null, isPlatformAdmin: true }, shown: true },
      // the backend ranks a platform admin as Owner even over a lower member row
      { name: 'platform admin who is a Viewer member', reply: { role: 'Viewer', isPlatformAdmin: true }, shown: true },
      { name: 'no role and not a platform admin', reply: { role: null, isPlatformAdmin: false }, shown: false },
      { name: 'unknown role string', reply: { role: 'Auditor', isPlatformAdmin: false }, shown: false },
      { name: 'lower-case admin (the backend compares exactly)', reply: { role: 'admin', isPlatformAdmin: false }, shown: false },
    ];

    for (const c of roleCases) {
      it(`${c.shown ? 'shows' : 'hides'} both controls for ${c.name}`, async () => {
        clusterServiceSpy.getMyRole.mockReturnValue(of(c.reply));
        await expectControls(c.shown);
        expect(clusterServiceSpy.getMyRole).toHaveBeenCalledWith('cluster-1');
      });
    }

    it('hides both controls while the role is loading and shows them once an Admin reply lands', async () => {
      const pending = new Subject<{ role: string | null; isPlatformAdmin: boolean }>();
      clusterServiceSpy.getMyRole.mockReturnValue(pending);
      await render();
      expect(joinButtonShown()).toBe(false);
      expect(component.canMintOtp()).toBe(false);

      pending.next({ role: 'Admin', isPlatformAdmin: false });
      fixture.detectChanges();
      expect(joinButtonShown()).toBe(true);
      expect(await reconnectItemShown()).toBe(true);
    });

    it('hides both controls when the role request fails with a server error', async () => {
      clusterServiceSpy.getMyRole.mockReturnValue(
        throwError(() => new HttpErrorResponse({ status: 500, statusText: 'Server Error' })),
      );
      await expectControls(false);
    });

    it('hides both controls when the role request fails without a response (status 0)', async () => {
      clusterServiceSpy.getMyRole.mockReturnValue(
        throwError(() => new HttpErrorResponse({ status: 0, statusText: 'Unknown Error' })),
      );
      await expectControls(false);
    });

    it('hides both controls on a 404 from my-role (cluster not found)', async () => {
      clusterServiceSpy.getMyRole.mockReturnValue(
        throwError(() => new HttpErrorResponse({ status: 404, statusText: 'Not Found' })),
      );
      await expectControls(false);
    });

    // Grant-only caller: my-role answers 403 (neither owner, member nor platform admin) while the
    // API ranks a grant holder as Owner and lets them mint; the server list is readable for the
    // same caller (has_cluster_access_db accepts the grant). A 403 plus a loaded list can only be
    // a grant holder, because every other caller with access gets a 200 from my-role.
    describe('403 from my-role (grant-only caller)', () => {
      const forbidden = (): unknown =>
        throwError(() => new HttpErrorResponse({ status: 403, statusText: 'Forbidden' }));

      it('shows both controls once the server list loaded (access proven by the list)', async () => {
        clusterServiceSpy.getMyRole.mockReturnValue(forbidden());
        await expectControls(true);
      });

      it('hides both controls when the server list did not load (access not proven)', async () => {
        clusterServiceSpy.getMyRole.mockReturnValue(forbidden());
        serverServiceSpy.getByCluster.mockReturnValue(
          throwError(() => new HttpErrorResponse({ status: 403, statusText: 'Forbidden' })),
        );
        await render();
        expect(joinButtonShown()).toBe(false);
        expect(component.canMintOtp()).toBe(false);
      });

      it('hides both controls while the server list is still loading', async () => {
        clusterServiceSpy.getMyRole.mockReturnValue(forbidden());
        serverServiceSpy.getByCluster.mockReturnValue(new Subject<Server[]>());
        await render();
        expect(joinButtonShown()).toBe(false);
        expect(component.canMintOtp()).toBe(false);
      });

      it('a 403 does not override a known lower role', async () => {
        // a Viewer member who also holds a grant: my-role answers 200 Viewer, the backend reads
        // the member row first and refuses; the controls stay hidden
        clusterServiceSpy.getMyRole.mockReturnValue(of({ role: 'Viewer', isPlatformAdmin: false }));
        await expectControls(false);
      });
    });
  });

  // VEZHA-227 (QA): pause / resume, agent upgrade and delete are refused by the backend to
  // every role below Admin (`require_server_cluster_admin_db`: rank <= Admin, platform admins
  // and owners pass, a grant holder ranks as Owner), so the controls follow the same rule.
  describe('server administration controls by cluster role (VEZHA-227)', () => {
    type Reply = { role: string | null; isPlatformAdmin: boolean };
    const outdated: Server = { ...mockServers[0], latestAgentVersion: '0.3.0' };
    const forbidden = (): unknown =>
      throwError(() => new HttpErrorResponse({ status: 403, statusText: 'Forbidden' }));

    async function render(): Promise<void> {
      fixture.detectChanges();
      await fixture.whenStable();
      fixture.detectChanges();
    }

    /** Opens the (first row's) action menu and returns its items' text and its divider count. */
    async function openMenu(): Promise<{ items: string[]; dividers: number }> {
      const trigger: HTMLButtonElement | null =
        fixture.nativeElement.querySelector('button[nz-dropdown]');
      expect(trigger).not.toBeNull();
      trigger!.click();
      fixture.detectChanges();
      await new Promise((resolve) => setTimeout(resolve, 250));
      fixture.detectChanges();
      await fixture.whenStable();
      const menus = document.body.querySelectorAll('.cdk-overlay-container ul[nz-menu]');
      expect(menus.length).toBe(1);
      const menu = menus[0];
      const items = Array.from(menu.querySelectorAll('li[nz-menu-item]')).map((li) =>
        (li.textContent ?? '').trim(),
      );
      expect(items).toContain('servers.liveView');
      return { items, dividers: menu.querySelectorAll('li[nz-menu-divider]').length };
    }

    function upgradeTagShown(): boolean {
      return fixture.nativeElement.querySelector('.upgrade-tag') !== null;
    }

    const ADMIN_ITEMS = ['servers.pause', 'servers.upgradeAgent', 'servers.reconnectOtp', 'servers.delete'];
    const ALWAYS_ITEMS = ['servers.liveView', 'servers.processes'];
    const REMOTE_ITEMS = ['servers.terminal', 'servers.remoteDesktop'];

    const cases: { name: string; reply: Reply; admin: boolean }[] = [
      { name: 'Viewer', reply: { role: 'Viewer', isPlatformAdmin: false }, admin: false },
      { name: 'Manager', reply: { role: 'Manager', isPlatformAdmin: false }, admin: false },
      { name: 'Admin', reply: { role: 'Admin', isPlatformAdmin: false }, admin: true },
      { name: 'Owner', reply: { role: 'Owner', isPlatformAdmin: false }, admin: true },
      { name: 'platform admin without a member row', reply: { role: null, isPlatformAdmin: true }, admin: true },
      { name: 'platform admin who is a Viewer member', reply: { role: 'Viewer', isPlatformAdmin: true }, admin: true },
      { name: 'lower-case admin (exact comparison)', reply: { role: 'admin', isPlatformAdmin: false }, admin: false },
      { name: 'no role', reply: { role: null, isPlatformAdmin: false }, admin: false },
    ];

    for (const c of cases) {
      it(`${c.admin ? 'shows' : 'hides'} pause, upgrade (menu and tag), reconnect and delete for ${c.name}`, async () => {
        clusterServiceSpy.getMyRole.mockReturnValue(of(c.reply));
        serverServiceSpy.getByCluster.mockReturnValue(of([outdated]));
        await render();
        expect(upgradeTagShown()).toBe(c.admin);
        const { items, dividers } = await openMenu();
        expect(items).toEqual(c.admin ? [
          'servers.pause', 'servers.liveView', 'servers.processes', 'servers.terminal',
          'servers.remoteDesktop', 'servers.upgradeAgent', 'servers.reconnectOtp', 'servers.delete',
        ] : ALWAYS_ITEMS);
        // two groups below the always-visible items for an admin, none (no empty trailing
        // divider) for a caller who sees none of them
        expect(dividers).toBe(c.admin ? 2 : 0);
      });
    }

    it('hides every admin control while the role is loading, shows them once an Admin reply lands', async () => {
      const pending = new Subject<Reply>();
      clusterServiceSpy.getMyRole.mockReturnValue(pending);
      serverServiceSpy.getByCluster.mockReturnValue(of([outdated]));
      await render();
      expect(upgradeTagShown()).toBe(false);
      expect(component.canAdminServers()).toBe(false);
      pending.next({ role: 'Admin', isPlatformAdmin: false });
      fixture.detectChanges();
      expect(upgradeTagShown()).toBe(true);
      const { items } = await openMenu();
      expect(items).toEqual(expect.arrayContaining(ADMIN_ITEMS));
    });

    for (const [name, status] of [['a server error', 500], ['no response', 0], ['a 404', 404]] as const) {
      it(`hides every admin control when my-role fails with ${name}`, async () => {
        clusterServiceSpy.getMyRole.mockReturnValue(
          throwError(() => new HttpErrorResponse({ status, statusText: 'x' })),
        );
        serverServiceSpy.getByCluster.mockReturnValue(of([outdated]));
        await render();
        expect(upgradeTagShown()).toBe(false);
        const { items, dividers } = await openMenu();
        expect(items).toEqual(ALWAYS_ITEMS);
        expect(dividers).toBe(0);
      });
    }

    it('grant-only caller (my-role 403, list loaded): every admin control shows, as the backend ranks a grant holder Owner', async () => {
      clusterServiceSpy.getMyRole.mockReturnValue(forbidden());
      serverServiceSpy.getByCluster.mockReturnValue(of([outdated]));
      await render();
      expect(upgradeTagShown()).toBe(true);
      const { items } = await openMenu();
      expect(items).toEqual(expect.arrayContaining(ADMIN_ITEMS));
    });

    it('my-role 403 and no list (nothing proves access): every admin control stays hidden', async () => {
      clusterServiceSpy.getMyRole.mockReturnValue(forbidden());
      serverServiceSpy.getByCluster.mockReturnValue(new Subject<Server[]>());
      await render();
      expect(component.canAdminServers()).toBe(false);
      expect(component.canMintOtp()).toBe(false);
    });

    it('the list loaded but my-role is still slow: nothing shows until the role is known', async () => {
      const pending = new Subject<Reply>();
      clusterServiceSpy.getMyRole.mockReturnValue(pending);
      serverServiceSpy.getByCluster.mockReturnValue(of([outdated]));
      await render();
      expect(component.canAdminServers()).toBe(false);
      expect(component.canMintOtp()).toBe(false);
      pending.error(new HttpErrorResponse({ status: 403, statusText: 'Forbidden' }));
      fixture.detectChanges();
      expect(component.canAdminServers()).toBe(true);
      expect(component.canMintOtp()).toBe(true);
    });

    it('a menu with no outdated agent still has one divider group for an Admin (reconnect, delete)', async () => {
      clusterServiceSpy.getMyRole.mockReturnValue(of({ role: 'Admin', isPlatformAdmin: false }));
      serverServiceSpy.getByCluster.mockReturnValue(of([mockServers[0]]));
      await render();
      expect(upgradeTagShown()).toBe(false);
      const { items, dividers } = await openMenu();
      expect(items).toEqual([
        'servers.pause', 'servers.liveView', 'servers.processes', 'servers.terminal',
        'servers.remoteDesktop', 'servers.reconnectOtp', 'servers.delete',
      ]);
      expect(dividers).toBe(2);
    });

    describe('Terminal and Remote Desktop follow the remote-control gate (VEZHA-227)', () => {
      // backend: verify_server_admin_access (Owner or Admin) on the terminal and vnc tunnels,
      // while Live View and Processes only need membership (live-telemetry)
      const remoteCases: { name: string; reply: Reply; shown: boolean }[] = [
        { name: 'Viewer', reply: { role: 'Viewer', isPlatformAdmin: false }, shown: false },
        { name: 'Manager', reply: { role: 'Manager', isPlatformAdmin: false }, shown: false },
        { name: 'Admin', reply: { role: 'Admin', isPlatformAdmin: false }, shown: true },
        { name: 'Owner', reply: { role: 'Owner', isPlatformAdmin: false }, shown: true },
        { name: 'platform admin without a member row', reply: { role: null, isPlatformAdmin: true }, shown: true },
        { name: 'lower-case admin (exact comparison)', reply: { role: 'admin', isPlatformAdmin: false }, shown: false },
      ];

      for (const c of remoteCases) {
        it(`${c.shown ? 'shows' : 'hides'} Terminal and Remote Desktop for ${c.name}, Live View and Processes always`, async () => {
          clusterServiceSpy.getMyRole.mockReturnValue(of(c.reply));
          await render();
          expect(component.canRemoteControl()).toBe(c.shown);
          const { items } = await openMenu();
          expect(items).toEqual(expect.arrayContaining(ALWAYS_ITEMS));
          for (const item of REMOTE_ITEMS) {
            expect(items.includes(item)).toBe(c.shown);
          }
        });
      }

      it('hides both items while the role is loading and when my-role then fails with a server error', async () => {
        const pending = new Subject<Reply>();
        clusterServiceSpy.getMyRole.mockReturnValue(pending);
        await render();
        expect(component.canRemoteControl()).toBe(false);
        pending.error(new HttpErrorResponse({ status: 500, statusText: 'x' }));
        fixture.detectChanges();
        expect(component.canRemoteControl()).toBe(false);
      });

      it('a grant-only caller (my-role 403, list loaded) sees both items', async () => {
        clusterServiceSpy.getMyRole.mockReturnValue(forbidden());
        await render();
        expect(component.canRemoteControl()).toBe(true);
        const { items } = await openMenu();
        expect(items).toEqual(expect.arrayContaining(REMOTE_ITEMS));
      });

      it('keeps the licence modal for an Admin on a server below Level 720', async () => {
        clusterServiceSpy.getMyRole.mockReturnValue(of({ role: 'Admin', isPlatformAdmin: false }));
        await render();
        const { items } = await openMenu();
        expect(items).toEqual(expect.arrayContaining(REMOTE_ITEMS));
        component.onGatedAction(mockServers[0], 'terminal');
        expect(modalSpy.info).toHaveBeenCalledWith(
          expect.objectContaining({ nzTitle: 'License Upgrade Required' }),
        );
      });

      it('a Viewer on a server below Level 720 gets no Terminal or Remote Desktop entry, so no licence prompt for it', async () => {
        clusterServiceSpy.getMyRole.mockReturnValue(of({ role: 'Viewer', isPlatformAdmin: false }));
        await render();
        const { items } = await openMenu();
        expect(items).toEqual(ALWAYS_ITEMS);
      });
    });

    describe('the cluster id of a reused component instance changes', () => {
      it('loads the role and the servers of the new cluster and drops the old controls and OTP', async () => {
        clusterServiceSpy.getMyRole.mockImplementation((id: string) =>
          of({ role: id === 'cluster-1' ? 'Owner' : 'Viewer', isPlatformAdmin: false }));
        await render();
        component.otpResult.set(mockOtp);
        expect(component.canMintOtp()).toBe(true);
        expect(component.canAdminServers()).toBe(true);

        componentRef.setInput('id', 'cluster-2');
        fixture.detectChanges();

        expect(clusterServiceSpy.getMyRole).toHaveBeenLastCalledWith('cluster-2');
        expect(serverServiceSpy.getByCluster).toHaveBeenLastCalledWith('cluster-2', undefined);
        expect(component.canMintOtp()).toBe(false);
        expect(component.canAdminServers()).toBe(false);
        expect(component.otpResult()).toBeNull();
      });

      it('shows the controls when the new cluster grants a higher role', async () => {
        clusterServiceSpy.getMyRole.mockImplementation((id: string) =>
          of({ role: id === 'cluster-1' ? 'Viewer' : 'Admin', isPlatformAdmin: false }));
        await render();
        expect(component.canMintOtp()).toBe(false);
        componentRef.setInput('id', 'cluster-2');
        fixture.detectChanges();
        expect(component.canMintOtp()).toBe(true);
        expect(component.canAdminServers()).toBe(true);
      });

      it('hides the controls while the new role loads (the old role is not kept)', async () => {
        const second = new Subject<Reply>();
        clusterServiceSpy.getMyRole.mockImplementation((id: string) =>
          id === 'cluster-1' ? of({ role: 'Owner', isPlatformAdmin: false }) : second);
        await render();
        expect(component.canMintOtp()).toBe(true);
        componentRef.setInput('id', 'cluster-2');
        fixture.detectChanges();
        expect(component.canMintOtp()).toBe(false);
        expect(component.canAdminServers()).toBe(false);
        second.next({ role: 'Manager', isPlatformAdmin: false });
        expect(component.canMintOtp()).toBe(false);
      });

      it('a slow answer for the old cluster does not land after the switch', async () => {
        const first = new Subject<Reply>();
        clusterServiceSpy.getMyRole.mockImplementation((id: string) =>
          id === 'cluster-1' ? first : of({ role: 'Viewer', isPlatformAdmin: false }));
        await render();
        componentRef.setInput('id', 'cluster-2');
        fixture.detectChanges();
        expect(component.canMintOtp()).toBe(false);
        first.next({ role: 'Owner', isPlatformAdmin: false });
        fixture.detectChanges();
        expect(component.canMintOtp()).toBe(false);
        expect(component.canAdminServers()).toBe(false);
      });

      it('a slow server list of the old cluster does not overwrite the new one', async () => {
        const first = new Subject<Server[]>();
        const other: Server = { ...mockServers[0], id: 'server-9', clusterId: 'cluster-2' };
        serverServiceSpy.getByCluster.mockImplementation((id: string) =>
          id === 'cluster-1' ? first : of([other]));
        await render();
        componentRef.setInput('id', 'cluster-2');
        fixture.detectChanges();
        expect(component.servers()).toEqual([other]);
        first.next(mockServers);
        expect(component.servers()).toEqual([other]);
      });

      it('a grant-only 403 of the old cluster does not carry over to the new one', async () => {
        clusterServiceSpy.getMyRole.mockImplementation((id: string) =>
          id === 'cluster-1' ? forbidden() : new Subject<Reply>());
        await render();
        expect(component.canMintOtp()).toBe(true);
        componentRef.setInput('id', 'cluster-2');
        fixture.detectChanges();
        expect(component.canMintOtp()).toBe(false);
      });

      it('a 403 of my-role for the new cluster needs the NEW cluster list as proof of access', async () => {
        // the list of cluster-1 loaded (proof for cluster-1 only); cluster-2's list is still pending
        clusterServiceSpy.getMyRole.mockReturnValue(forbidden());
        serverServiceSpy.getByCluster.mockImplementation((id: string) =>
          id === 'cluster-1' ? of(mockServers) : new Subject<Server[]>());
        await render();
        expect(component.canMintOtp()).toBe(true);
        componentRef.setInput('id', 'cluster-2');
        fixture.detectChanges();
        expect(component.canMintOtp()).toBe(false);
        expect(component.canAdminServers()).toBe(false);
      });
    });

    it('releases its requests when the component is destroyed', async () => {
      const role = new Subject<Reply>();
      const list = new Subject<Server[]>();
      clusterServiceSpy.getMyRole.mockReturnValue(role);
      serverServiceSpy.getByCluster.mockReturnValue(list);
      await render();
      expect(role.observed).toBe(true);
      expect(list.observed).toBe(true);
      fixture.destroy();
      expect(role.observed).toBe(false);
      expect(list.observed).toBe(false);
    });
  });

  // VEZHA-232: a locked, a wrong and an expired code are answered alike by the server (a
  // distinct answer would be an oracle), so the dialog gives ONE guidance text for the join and
  // the reconnect code: it lives 10 minutes, and when the agent says "Invalid or expired code",
  // ask an Admin for a new one. It must not name a lock state or promise how a lock ends.
  describe('OTP guidance (VEZHA-232)', () => {
    const HELP = '[data-testid="otp-help"]';

    async function render(): Promise<void> {
      fixture.detectChanges();
      await fixture.whenStable();
      fixture.detectChanges();
    }

    function help(): string | null {
      const el: HTMLElement | null = fixture.nativeElement.querySelector(HELP);
      return el ? (el.textContent ?? '').trim() : null;
    }

    it('shows nothing while no code is displayed', async () => {
      await render();
      expect(help()).toBeNull();
    });

    it('shows the guidance with a join code', async () => {
      serverServiceSpy.generateJoinOtp.mockReturnValue(of(mockOtp));
      await render();
      component.generateJoinOtp();
      await render();
      expect(fixture.nativeElement.textContent).toContain('123456');
      expect(help()).toBe('servers.otpHelp');
    });

    it('shows the same guidance with a reconnect code', async () => {
      serverServiceSpy.generateReconnectOtp.mockReturnValue(
        of({ ...mockOtp, serverId: 'server-1' }),
      );
      await render();
      component.generateReconnectOtp('server-1');
      await render();
      expect(fixture.nativeElement.textContent).toContain('vezha-agent reconnect');
      expect(help()).toBe('servers.otpHelp');
    });

    function cardTitle(): string {
      const el: HTMLElement | null = fixture.nativeElement.querySelector('.otp-card .ant-card-head-title');
      return (el?.textContent ?? '').trim();
    }

    it('titles a join code "Join OTP" and a reconnect code "Reconnect OTP" (QA)', async () => {
      serverServiceSpy.generateJoinOtp.mockReturnValue(of(mockOtp));
      serverServiceSpy.generateReconnectOtp.mockReturnValue(
        of({ ...mockOtp, serverId: 'server-1' }),
      );
      await render();
      component.generateJoinOtp();
      await render();
      expect(cardTitle()).toBe('servers.joinOtp');
      component.generateReconnectOtp('server-1');
      await render();
      expect(cardTitle()).toBe('servers.reconnectOtp');
      // the help text is the same under both titles
      expect(help()).toBe('servers.otpHelp');
    });

    it('the command carries --endpoint and --ingress-endpoint of this installation, join and reconnect (TL)', () => {
      const endpoint = `${window.location.protocol}//grpc.${window.location.host}`;
      const join = component.joinCommand(mockOtp);
      expect(join).toContain(`--endpoint ${endpoint} \\`);
      expect(join).toContain(`--ingress-endpoint ${endpoint}`);
      expect(join).toContain('--cluster-id');
      expect(join).not.toContain('--server-id');
      const reconnect = component.joinCommand({ ...mockOtp, serverId: 'server-1' });
      expect(reconnect).toContain('vezha-agent reconnect');
      expect(reconnect).toContain('--server-id server-1');
      expect(reconnect).toContain(`--endpoint ${endpoint} \\`);
      expect(reconnect).toContain(`--ingress-endpoint ${endpoint}`);
      // the last line has no trailing backslash
      expect(join.trimEnd().endsWith(endpoint)).toBe(true);
      // VEZHA-208 E-UX1 (finding 8): the code is in VEZHA_OTP, in front of the command, and never
      // in the deprecated `--otp` flag (visible in the process list); reconnect likewise
      expect(join.startsWith(`VEZHA_OTP='123456' vezha-agent join`)).toBe(true);
      expect(reconnect.startsWith(`VEZHA_OTP='123456' vezha-agent reconnect`)).toBe(true);
      expect(join).not.toMatch(/--otp(\s|$)/);
      expect(reconnect).not.toMatch(/--otp(\s|$)/);
    });

    it('both card titles exist in English and Ukrainian (QA)', () => {
      for (const lang of [en, uk]) {
        expect(lang.servers.joinOtp).toBeTruthy();
        expect(lang.servers.reconnectOtp).toBeTruthy();
        expect(lang.servers.reconnectOtp).not.toBe(lang.servers.joinOtp);
      }
    });

    it('renders the English text, and the Ukrainian one, in the dialog', async () => {
      const translate = TestBed.inject(TranslateService);
      translate.setFallbackLang('en');
      translate.setTranslation('en', en);
      translate.setTranslation('uk', uk);
      serverServiceSpy.generateJoinOtp.mockReturnValue(of(mockOtp));
      await render();
      component.generateJoinOtp();
      translate.use('en');
      await render();
      expect(help()).toBe(en.servers.otpHelp);
      translate.use('uk');
      await render();
      expect(help()).toBe(uk.servers.otpHelp);
    });

    it('falls back to English for a language without the key', async () => {
      const translate = TestBed.inject(TranslateService);
      translate.setFallbackLang('en');
      translate.setTranslation('en', en);
      translate.setTranslation('fr', { servers: { title: 'Serveurs' } });
      serverServiceSpy.generateJoinOtp.mockReturnValue(of(mockOtp));
      await render();
      component.generateJoinOtp();
      translate.use('fr');
      await render();
      expect(help()).toBe(en.servers.otpHelp);
    });

    it('the texts say: 10 minutes, ask an Admin, same for every bad code; no lock state, no promise', () => {
      const enText = en.servers.otpHelp;
      expect(enText).toContain('10 minutes');
      expect(enText).toContain('ask an Admin for a new one');
      expect(enText).toContain('Invalid or expired code');
      expect(enText).toMatch(/wrong, expired or locked/);
      const ukText = uk.servers.otpHelp;
      expect(ukText).toContain('10 хвилин');
      expect(ukText).toContain('Адміністратора');
      expect(ukText).toContain('Invalid or expired code');
      for (const text of [enText, ukText]) {
        // no statement about how or when a lock ends, and no retry advice
        expect(text).not.toMatch(/unlock|until|after|wait|again|retry|remain|розблок|доки|через|зачекай|ще раз|повтор/i);
      }
    });
  });

  // VEZHA-169: nz-modal renders a string `nzContent` as HTML; the server name, the hostname and the
  // agent version are text the agent sent, so a modal that names the server must escape them.
  describe('modals that name a server escape what the agent sent', () => {
    const hostile: Server = {
      ...mockServers[0],
      name: '<img src=x onerror=alert(1)>"&',
      hostname: '<script>alert(2)</script>',
      agentVersion: '<b onmouseover=alert(3)>1.0</b>',
      latestAgentVersion: '<i>2.0</i>',
    };

    function contentOf(call: () => void): string {
      call();
      const options = modalSpy.confirm.mock.calls[0][0];
      return options.nzContent as string;
    }

    it('the upgrade confirmation shows the name and both versions as text', () => {
      const html = contentOf(() => component.upgradeAgent(hostile));
      expect(html).not.toMatch(/<(img|script|b|i)\b/i);
      expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;&quot;&amp;');
      expect(html).toContain('&lt;b onmouseover=alert(3)&gt;1.0&lt;/b&gt;');
      expect(html).toContain('&lt;i&gt;2.0&lt;/i&gt;');
    });

    it('the delete confirmation shows the name as text, and the hostname when there is no name', () => {
      const html = contentOf(() => component.confirmDelete(hostile));
      expect(html).not.toMatch(/<(img|script)\b/i);
      expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;&quot;&amp;');
      modalSpy.confirm.mockClear();
      const byHostname = contentOf(() => component.confirmDelete({ ...hostile, name: '' }));
      expect(byHostname).not.toMatch(/<script\b/i);
      expect(byHostname).toContain('&lt;script&gt;alert(2)&lt;/script&gt;');
    });

    it('an ordinary name and version are shown unchanged', () => {
      const html = contentOf(() => component.upgradeAgent(mockServers[0]));
      expect(html).toContain('"web-01" from 0.2.0 to 0.2.0?');
    });
  });
});
