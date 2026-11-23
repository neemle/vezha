import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { TranslateModule } from '@ngx-translate/core';
import { HttpErrorResponse } from '@angular/common/http';
import { Observable, of, throwError } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { ServiceListComponent } from './service-list.component';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import {
  SERVICE_CONTROL_AVAILABLE,
  SERVICE_CONTROL_AVAILABLE_TOKEN,
} from '../../core/utils/server-roles';

/**
 * VEZHA-198: the Services page offers start / stop / restart only while the agent implements
 * service control (`SERVICE_CONTROL_AVAILABLE`, false today: the backend answers a fixed 501) and
 * only to a caller the backend's Manager gate (0x000B000A) lets through: Owner, Admin, Manager,
 * a platform admin and a legacy access-grant holder; never a Viewer. The list itself always shows.
 * A refusal of a control call is shown with the server's own text, as text.
 *
 * The constant is a module `const` (the Angular unit-test builder refuses `vi.mock` of a relative
 * module), so the page reads it through `SERVICE_CONTROL_AVAILABLE_TOKEN`, whose default is the
 * constant: a case that leaves `control.available` false provides nothing and so tests the real
 * default; a case that sets it provides `true` (the day the agent implements service control).
 */
const control = { available: false };

const CASE_TIMEOUT_MS = 20_000;
const WARM_UP_TIMEOUT_MS = 60_000;

describe('ServiceListComponent role gating (VEZHA-198)', { timeout: CASE_TIMEOUT_MS }, () => {
  class FakeEventSource {
    static instances: FakeEventSource[] = [];
    static readonly CLOSED = 2;
    readyState = 0;
    onopen: (() => void) | null = null;
    onmessage: ((ev: unknown) => void) | null = null;
    onerror: (() => void) | null = null;
    constructor(public url: string, public init?: unknown) { FakeEventSource.instances.push(this); }
    close() { this.readyState = FakeEventSource.CLOSED; }
  }

  const service = (name: string, status: string, isAgent = false) => ({
    name, displayName: `display-${name}`, status, enabled: true, description: `desc-${name}`, isAgent,
  });
  const SERVICES = [service('nginx.service', 'running'), service('cron.service', 'stopped')];

  const MANAGER_403 =
    'Manager, Admin or Owner role required to control services and docker on a server';
  const NOT_IMPLEMENTED = 'service control is not implemented by the agent';

  let fixture: ComponentFixture<ServiceListComponent>;
  let serverService: {
    getById: ReturnType<typeof vi.fn>;
    controlService: ReturnType<typeof vi.fn>;
  };
  let clusterService: { getMyRole: ReturnType<typeof vi.fn> };
  let messages: { success: ReturnType<typeof vi.fn>; error: ReturnType<typeof vi.fn> };
  let modal: { confirm: ReturnType<typeof vi.fn> };

  const page = () => fixture.nativeElement as HTMLElement;
  const buttons = () =>
    Array.from(page().querySelectorAll('button')).map((b) => (b.textContent ?? '').trim());
  const has = (label: string) => buttons().some((b) => b.includes(label));
  const headers = () =>
    Array.from(page().querySelectorAll('th')).map((h) => (h.textContent ?? '').trim());

  async function openAs(role: Observable<{ role: string | null; isPlatformAdmin: boolean }>) {
    FakeEventSource.instances = [];
    messages = { success: vi.fn(), error: vi.fn() };
    modal = { confirm: vi.fn() };
    serverService = {
      getById: vi.fn().mockReturnValue(
        of({ id: 's1', clusterId: 'c-of-server', name: 'srv', hostname: 'h', alias: null }),
      ),
      controlService: vi.fn().mockReturnValue(of({ success: true })),
    };
    clusterService = { getMyRole: vi.fn().mockReturnValue(role) };
    vi.stubGlobal('EventSource', FakeEventSource);
    await TestBed.configureTestingModule({
      imports: [ServiceListComponent, TranslateModule.forRoot()],
      providers: [
        provideRouter([]),
        { provide: NzModalService, useValue: modal },
        { provide: NzMessageService, useValue: messages },
        { provide: ServerService, useValue: serverService },
        { provide: ClusterService, useValue: clusterService },
        ...(control.available
          ? [{ provide: SERVICE_CONTROL_AVAILABLE_TOKEN, useValue: true }]
          : []),
      ],
    }).compileComponents();
    fixture = TestBed.createComponent(ServiceListComponent);
    fixture.componentRef.setInput('clusterId', 'c1');
    fixture.componentRef.setInput('serverId', 's1');
    fixture.detectChanges();
    FakeEventSource.instances[0].onmessage?.({ data: JSON.stringify({ services: SERVICES }) });
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
  }

  beforeAll(async () => {
    await openAs(of({ role: 'Owner', isPlatformAdmin: false }));
    fixture.destroy();
    TestBed.resetTestingModule();
    vi.unstubAllGlobals();
  }, WARM_UP_TIMEOUT_MS);

  afterEach(() => {
    control.available = false;
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    TestBed.resetTestingModule();
  });

  const grant403 = () =>
    throwError(() => new HttpErrorResponse({ status: 403, error: { error: 'cluster access denied' } }));

  const cases: { who: string; me: Observable<{ role: string | null; isPlatformAdmin: boolean }>; canControl: boolean }[] = [
    { who: 'Owner', me: of({ role: 'Owner', isPlatformAdmin: false }), canControl: true },
    { who: 'Admin', me: of({ role: 'Admin', isPlatformAdmin: false }), canControl: true },
    { who: 'Manager', me: of({ role: 'Manager', isPlatformAdmin: false }), canControl: true },
    { who: 'Viewer', me: of({ role: 'Viewer', isPlatformAdmin: false }), canControl: false },
    { who: 'platform admin who is no member', me: of({ role: null, isPlatformAdmin: true }), canControl: true },
    { who: 'legacy access-grant holder (my-role 403)', me: grant403(), canControl: true },
    { who: 'a role nobody knows', me: of({ role: 'Auditor', isPlatformAdmin: false }), canControl: false },
    { who: 'my-role failed with 500', me: throwError(() => new HttpErrorResponse({ status: 500 })), canControl: false },
    { who: 'my-role failed with 404', me: throwError(() => new HttpErrorResponse({ status: 404 })), canControl: false },
    { who: 'my-role failed on the network', me: throwError(() => new HttpErrorResponse({ status: 0 })), canControl: false },
    { who: 'my-role failed with something that is no HTTP answer', me: throwError(() => new Error('offline')), canControl: false },
  ];

  for (const c of cases) {
    it(`${c.who}: canControl ${c.canControl}, and with the agent unable to control services no action is offered`, async () => {
      expect(control.available).toBe(false);
      await openAs(c.me);
      const cmp = fixture.componentInstance;
      expect(cmp.canControl(), c.who).toBe(c.canControl);
      expect(cmp.showServiceControl(), c.who).toBe(false);
      for (const label of ['services.start', 'services.stop', 'services.restart']) {
        expect(has(label), `${c.who} ${label}`).toBe(false);
      }
      expect(headers().some((h) => h.includes('services.actions')), c.who).toBe(false);
      // the list stays: both services with their description, for every caller
      expect(page().textContent).toContain('display-nginx.service');
      expect(page().textContent).toContain('desc-cron.service');
      expect(page().querySelectorAll('tbody tr').length).toBe(SERVICES.length);
    });

    it(`${c.who}: with service control available the buttons show ${c.canControl ? 'to the caller' : 'to nobody'}`, async () => {
      control.available = true;
      await openAs(c.me);
      const cmp = fixture.componentInstance;
      expect(cmp.canControl(), c.who).toBe(c.canControl);
      expect(cmp.showServiceControl(), c.who).toBe(c.canControl);
      expect(headers().some((h) => h.includes('services.actions')), c.who).toBe(c.canControl);
      for (const label of ['services.start', 'services.stop', 'services.restart']) {
        expect(has(label), `${c.who} ${label}`).toBe(c.canControl);
      }
      if (c.canControl) {
        // the running service gets Stop and Restart, the stopped one Start and Restart
        const rows = Array.from(page().querySelectorAll('tbody tr'));
        const labels = (needle: string) =>
          Array.from(rows.find((r) => (r.textContent ?? '').includes(needle))!.querySelectorAll('button'))
            .map((b) => (b.textContent ?? '').trim());
        const running = labels('display-nginx.service');
        const stopped = labels('display-cron.service');
        expect(running.some((l) => l.includes('services.stop'))).toBe(true);
        expect(running.some((l) => l.includes('services.start'))).toBe(false);
        expect(stopped.some((l) => l.includes('services.start'))).toBe(true);
        expect(stopped.some((l) => l.includes('services.stop'))).toBe(false);
      }
      expect(page().querySelectorAll('tbody tr').length).toBe(SERVICES.length);
    });
  }

  it('the agent cannot control services today: the constant is false and the token defaults to it', () => {
    expect(SERVICE_CONTROL_AVAILABLE).toBe(false);
    TestBed.configureTestingModule({});
    expect(TestBed.inject(SERVICE_CONTROL_AVAILABLE_TOKEN)).toBe(false);
  });

  it('asks my-role for the cluster of the server that loaded', async () => {
    await openAs(of({ role: 'Owner', isPlatformAdmin: false }));
    expect(clusterService.getMyRole).toHaveBeenCalledTimes(1);
    expect(clusterService.getMyRole).toHaveBeenCalledWith('c-of-server');
  });

  it('a failed my-role after a good one withdraws the grant it had given (no stale Owner)', async () => {
    await openAs(grant403());
    expect(fixture.componentInstance.canControl()).toBe(true);
    const again = () =>
      (fixture.componentInstance as unknown as { loadMyRole(id: string): void }).loadMyRole('c1');
    // the page asks again (the server reloads): a good answer after a grant-holder one replaces
    // it by the role it names (a Viewer must not keep the Owner rank of the grant)
    clusterService.getMyRole.mockReturnValue(of({ role: 'Viewer', isPlatformAdmin: false }));
    again();
    expect(fixture.componentInstance.canControl()).toBe(false);
    // and a 500 is not a grant holder either
    clusterService.getMyRole.mockReturnValue(grant403());
    again();
    expect(fixture.componentInstance.canControl()).toBe(true);
    clusterService.getMyRole.mockReturnValue(throwError(() => new HttpErrorResponse({ status: 500 })));
    again();
    expect(fixture.componentInstance.canControl()).toBe(false);
  });

  describe('a refused or failed control call shows the server text, as text', () => {
    const svc = () => SERVICES[1] as never;

    const failWith = (error: unknown) => {
      serverService.controlService.mockReturnValue(throwError(() => error));
    };

    it('shows the text of the 403 of the Manager gate', async () => {
      await openAs(of({ role: 'Manager', isPlatformAdmin: false }));
      failWith(new HttpErrorResponse({ status: 403, error: { code: '0x000B000A', error: MANAGER_403 } }));
      fixture.componentInstance.onStart(svc());
      expect(serverService.controlService).toHaveBeenCalledWith(
        'c1', 's1', 'cron.service', 'start',
      );
      expect(messages.error).toHaveBeenCalledWith(MANAGER_403);
      expect(messages.error).not.toHaveBeenCalledWith('Service start failed');
      expect(fixture.componentInstance.actionLoading()).toBeNull();
    });

    it('shows the text of the fixed 501 of the backend', async () => {
      await openAs(of({ role: 'Owner', isPlatformAdmin: false }));
      failWith(new HttpErrorResponse({ status: 501, error: { code: '0x00030030', error: NOT_IMPLEMENTED } }));
      fixture.componentInstance.onStart(svc());
      expect(messages.error).toHaveBeenCalledWith(NOT_IMPLEMENTED);
    });

    it('escapes the server text: a message renders a string as HTML', async () => {
      await openAs(of({ role: 'Owner', isPlatformAdmin: false }));
      failWith(new HttpErrorResponse({ status: 403, error: { error: '<img src=x onerror=alert(1)> & "q"' } }));
      fixture.componentInstance.onStart(svc());
      expect(messages.error).toHaveBeenCalledWith(
        '&lt;img src=x onerror=alert(1)&gt; &amp; &quot;q&quot;',
      );
    });

    it('names the action when the answer carries no text or is not an HTTP answer', async () => {
      await openAs(of({ role: 'Owner', isPlatformAdmin: false }));
      failWith(new HttpErrorResponse({ status: 502, error: '<html>bad gateway</html>' }));
      fixture.componentInstance.onStart(svc());
      expect(messages.error).toHaveBeenLastCalledWith('Service start failed');
      failWith(new HttpErrorResponse({ status: 500, error: null }));
      fixture.componentInstance.onStart(svc());
      expect(messages.error).toHaveBeenLastCalledWith('Service start failed');
      failWith(new Error('offline'));
      fixture.componentInstance.onStart(svc());
      expect(messages.error).toHaveBeenLastCalledWith('Service start failed');
    });

    it('shows the failure the agent reported, escaped, and the success of a done call', async () => {
      await openAs(of({ role: 'Owner', isPlatformAdmin: false }));
      serverService.controlService.mockReturnValue(of({ success: false, error: '<b>unit not found</b>' }));
      fixture.componentInstance.onStart(svc());
      expect(messages.error).toHaveBeenLastCalledWith('&lt;b&gt;unit not found&lt;/b&gt;');
      serverService.controlService.mockReturnValue(of({ success: false }));
      fixture.componentInstance.onStart(svc());
      expect(messages.error).toHaveBeenLastCalledWith('Service start failed');
      serverService.controlService.mockReturnValue(of({ success: true }));
      fixture.componentInstance.onStart(svc());
      expect(messages.success).toHaveBeenCalledWith('Service start successful');
    });

    it('stop and restart ask for confirmation first, name the service escaped, and send the action; the agent service is never stopped', async () => {
      await openAs(of({ role: 'Owner', isPlatformAdmin: false }));
      const hostile = { ...service('x.service', 'running'), displayName: '<i>x</i>' } as never;
      fixture.componentInstance.onStop(hostile);
      fixture.componentInstance.onRestart(hostile);
      expect(modal.confirm).toHaveBeenCalledTimes(2);
      const [stop, restart] = modal.confirm.mock.calls.map(
        (call) => call[0] as { nzContent: string; nzOnOk: () => void },
      );
      expect(stop.nzContent).toContain('&lt;i&gt;x&lt;/i&gt;');
      expect(stop.nzContent).not.toContain('<i>');
      expect(serverService.controlService).not.toHaveBeenCalled();
      stop.nzOnOk();
      restart.nzOnOk();
      expect(serverService.controlService.mock.calls.map((c) => c[3])).toEqual(['stop', 'restart']);
      modal.confirm.mockClear();
      fixture.componentInstance.onStop(service('vezha-agent.service', 'running', true) as never);
      expect(modal.confirm).not.toHaveBeenCalled();
    });
  });
});
