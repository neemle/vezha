import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, ComponentRef } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter, Router } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError, Subject } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { TranslateModule } from '@ngx-translate/core';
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
    serverId: null,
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
    expect(component.otpResult()).toEqual(mockOtp);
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
});
