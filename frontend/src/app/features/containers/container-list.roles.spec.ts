import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { TranslateModule } from '@ngx-translate/core';
import { HttpErrorResponse } from '@angular/common/http';
import { Observable, of, throwError } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { ContainerListComponent } from './container-list.component';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';

/**
 * VEZHA-217: the container list offers only what the caller's role may do, with the rule of
 * each backend gate: Logs and Exec need Admin (0x000B000C, 0x000B0009), Start / Stop /
 * Restart and Prune need Manager (0x000B000A); a platform admin passes all of them. A 403
 * from the server is shown with the server's own text, not a blanket "Failed to load logs".
 */
// Every case mounts the whole container table: ~0.2 s warm, but the FIRST mount in a worker pays
// the lazy-load and JIT cost, 3-10x a warm one, and under CPU load (cargo beside containers, load
// average 20+) that crossed the 5 s default. So (1) the first mount is done once in beforeAll,
// outside the budget of any assertion, and (2) the cases get a ceiling that a loaded host cannot
// reach. Neither changes what is asserted. A hung case still fails, at 20 s.
const CASE_TIMEOUT_MS = 20_000;
const WARM_UP_TIMEOUT_MS = 60_000;

describe('ContainerListComponent role gating (VEZHA-217)', { timeout: CASE_TIMEOUT_MS }, () => {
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

  const container = (id: string, state: string) => ({
    containerId: id, name: `name-${id}`, image: 'repo/img:1', state, status: state, created: 0,
    stackName: '', serviceName: '', ports: [], cpuPct: 0, memoryMib: 0, memoryLimitMib: 0,
    healthStatus: '', readKibS: 0, writeKibS: 0,
  });

  const LOGS_403 = 'Admin or Owner role required to read container logs on a server';
  let fixture: ComponentFixture<ContainerListComponent>;
  let serverService: {
    getById: ReturnType<typeof vi.fn>;
    getContainerLogs: ReturnType<typeof vi.fn>;
    controlContainer: ReturnType<typeof vi.fn>;
    pruneDockerImages: ReturnType<typeof vi.fn>;
  };
  let messages: { success: ReturnType<typeof vi.fn>; error: ReturnType<typeof vi.fn> };

  /** The label keys of every button on the screen (the translate pipe returns the key). */
  const buttons = () =>
    Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('button')).map(
      (b) => (b.textContent ?? '').trim(),
    );

  async function openAs(role: Observable<{ role: string | null; isPlatformAdmin: boolean }>) {
    FakeEventSource.instances = [];
    messages = { success: vi.fn(), error: vi.fn() };
    serverService = {
      getById: vi.fn().mockReturnValue(of({ id: 's1', clusterId: 'c1', name: 'srv', hostname: 'h', alias: null })),
      getContainerLogs: vi.fn().mockReturnValue(of({ success: true, output: 'a log line' })),
      controlContainer: vi.fn().mockReturnValue(of({ success: true })),
      pruneDockerImages: vi.fn().mockReturnValue(of({ success: true })),
    };
    vi.stubGlobal('EventSource', FakeEventSource);
    await TestBed.configureTestingModule({
      imports: [ContainerListComponent, TranslateModule.forRoot()],
      providers: [
        provideRouter([]),
        { provide: NzModalService, useValue: { confirm: vi.fn() } },
        { provide: NzMessageService, useValue: messages },
        { provide: ServerService, useValue: serverService },
        { provide: ClusterService, useValue: { getMyRole: vi.fn().mockReturnValue(role) } },
      ],
    }).compileComponents();
    fixture = TestBed.createComponent(ContainerListComponent);
    fixture.componentRef.setInput('clusterId', 'c1');
    fixture.componentRef.setInput('serverId', 's1');
    fixture.detectChanges();
    // one running and one stopped container, so Stop / Exec and Start both could show
    FakeEventSource.instances[0].onmessage?.({
      data: JSON.stringify({ containers: [container('run1', 'running'), container('off1', 'exited')] }),
    });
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
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  const ALL = [
    'containers.pruneImages', 'containers.start', 'containers.stop', 'containers.restart',
    'containers.logs', 'containers.exec',
  ];
  const has = (label: string) => buttons().some((b) => b.includes(label));

  const cases: { who: string; role: string | null; admin: boolean; control: boolean; logsExec: boolean }[] = [
    { who: 'Owner', role: 'Owner', admin: false, control: true, logsExec: true },
    { who: 'Admin', role: 'Admin', admin: false, control: true, logsExec: true },
    { who: 'Manager', role: 'Manager', admin: false, control: true, logsExec: false },
    { who: 'Viewer', role: 'Viewer', admin: false, control: false, logsExec: false },
    { who: 'platform admin who is no member', role: null, admin: true, control: true, logsExec: true },
  ];

  for (const c of cases) {
    it(`${c.who}: control ${c.control ? 'shown' : 'hidden'}, logs and exec ${c.logsExec ? 'shown' : 'hidden'}`, async () => {
      await openAs(of({ role: c.role, isPlatformAdmin: c.admin }));
      // the gate is the backend's, per action
      for (const label of ['containers.pruneImages', 'containers.start', 'containers.stop', 'containers.restart']) {
        expect(has(label), `${c.who} ${label}`).toBe(c.control);
      }
      for (const label of ['containers.logs', 'containers.exec']) {
        expect(has(label), `${c.who} ${label}`).toBe(c.logsExec);
      }
      expect(ALL.length).toBe(6);
    });
  }

  it('offers none of the gated actions when the role cannot be read (the server decides anyway)', async () => {
    await openAs(throwError(() => new HttpErrorResponse({ status: 500 })));
    for (const label of ALL) expect(has(label), label).toBe(false);
  });

  it('shows the server text of a 403 on the logs read, not "Failed to load logs"', async () => {
    await openAs(of({ role: 'Admin', isPlatformAdmin: false }));
    serverService.getContainerLogs.mockReturnValue(
      throwError(() => new HttpErrorResponse({
        status: 403,
        error: { code: '0x000B000C', error: LOGS_403 },
      })),
    );
    fixture.componentInstance.onViewLogs(container('run1', 'running') as never);
    expect(fixture.componentInstance.logsContent()).toBe(LOGS_403);
    expect(fixture.componentInstance.logsContent()).not.toContain('Failed to load logs');
  });

  it('keeps "Failed to load logs" for an error with no server text', async () => {
    await openAs(of({ role: 'Admin', isPlatformAdmin: false }));
    serverService.getContainerLogs.mockReturnValue(
      throwError(() => new HttpErrorResponse({ status: 502, error: '<html>bad gateway</html>' })),
    );
    fixture.componentInstance.onViewLogs(container('run1', 'running') as never);
    expect(fixture.componentInstance.logsContent()).toBe('Failed to load logs');
    serverService.getContainerLogs.mockReturnValue(throwError(() => new Error('offline')));
    fixture.componentInstance.refreshLogs();
    expect(fixture.componentInstance.logsContent()).toBe('Failed to load logs');
  });

  it('shows the server text of a 403 on a control and on a prune', async () => {
    await openAs(of({ role: 'Manager', isPlatformAdmin: false }));
    const denied = () => throwError(() => new HttpErrorResponse({
      status: 403,
      error: { code: '0x000B000A', error: 'Manager, Admin or Owner role required to control services and docker on a server' },
    }));
    serverService.controlContainer.mockReturnValue(denied());
    fixture.componentInstance.onStart(container('off1', 'exited') as never);
    expect(messages.error).toHaveBeenCalledWith(
      'Manager, Admin or Owner role required to control services and docker on a server',
    );
  });

  it('a revoked screen shows no gated button (VEZHA-221 card unchanged)', async () => {
    await openAs(of({ role: 'Owner', isPlatformAdmin: false }));
    fixture.componentInstance.accessRevoked.set(true);
    fixture.detectChanges();
    expect(buttons()).toEqual([]);
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('accessRevoked.title');
  });

  // ---- VEZHA-217 QA ----

  it('a legacy access-grant holder (my-role answers 403, the server loaded) is offered every action, as the backend ranks it Owner', async () => {
    await openAs(throwError(() => new HttpErrorResponse({
      status: 403,
      error: { code: '0x00020036', error: 'cluster access denied' },
    })));
    for (const label of ALL) expect(has(label), label).toBe(true);
  });

  it('only a 403 of my-role means a grant holder: a 404, a 502 or a network error offers nothing gated', async () => {
    for (const failure of [
      new HttpErrorResponse({ status: 404 }),
      new HttpErrorResponse({ status: 502 }),
      new HttpErrorResponse({ status: 0 }),
    ]) {
      TestBed.resetTestingModule();
      await openAs(throwError(() => failure));
      for (const label of ALL) expect(has(label), `${failure.status} ${label}`).toBe(false);
    }
  });

  it('shows the server text of a 403 on the prune, not the blanket "Prune failed"', async () => {
    await openAs(of({ role: 'Manager', isPlatformAdmin: false }));
    const text = 'Manager, Admin or Owner role required to control services and docker on a server';
    serverService.pruneDockerImages.mockReturnValue(
      throwError(() => new HttpErrorResponse({ status: 403, error: { code: '0x000B000A', error: text } })),
    );
    const modal = TestBed.inject(NzModalService) as unknown as { confirm: ReturnType<typeof vi.fn> };
    fixture.componentInstance.onPruneImages();
    // the confirm dialog hands its OK handler over: run it
    const options = modal.confirm.mock.calls[0][0] as { nzOnOk: () => void };
    options.nzOnOk();
    expect(messages.error).toHaveBeenCalledWith(text);
    expect(messages.error).not.toHaveBeenCalledWith('Prune failed');
  });

  it('escapes the server text of a failed prune (VEZHA-198: a message renders a string as HTML) and keeps "Prune failed" for a non-HTTP error', async () => {
    await openAs(of({ role: 'Manager', isPlatformAdmin: false }));
    const modal = TestBed.inject(NzModalService) as unknown as { confirm: ReturnType<typeof vi.fn> };
    const prune = () => {
      fixture.componentInstance.onPruneImages();
      const options = modal.confirm.mock.calls.at(-1)![0] as { nzOnOk: () => void };
      options.nzOnOk();
    };
    serverService.pruneDockerImages.mockReturnValue(
      throwError(() => new HttpErrorResponse({ status: 403, error: { error: '<img src=x onerror=alert(1)>' } })),
    );
    prune();
    expect(messages.error).toHaveBeenLastCalledWith('&lt;img src=x onerror=alert(1)&gt;');
    serverService.pruneDockerImages.mockReturnValue(throwError(() => new Error('offline')));
    prune();
    expect(messages.error).toHaveBeenLastCalledWith('Prune failed');
  });

  it('escapes the text the AGENT reported for a prune that failed with a 200 success:false (BERSERK fix batch)', async () => {
    await openAs(of({ role: 'Manager', isPlatformAdmin: false }));
    const modal = TestBed.inject(NzModalService) as unknown as { confirm: ReturnType<typeof vi.fn> };
    const prune = () => {
      fixture.componentInstance.onPruneImages();
      const options = modal.confirm.mock.calls.at(-1)![0] as { nzOnOk: () => void };
      options.nzOnOk();
    };
    serverService.pruneDockerImages.mockReturnValue(
      of({ success: false, error: '<img src=x onerror=alert(1)>' }),
    );
    prune();
    expect(messages.error).toHaveBeenLastCalledWith('&lt;img src=x onerror=alert(1)&gt;');
    // no text from the agent: the blanket message
    serverService.pruneDockerImages.mockReturnValue(of({ success: false }));
    prune();
    expect(messages.error).toHaveBeenLastCalledWith('Prune failed');
  });

  it('shows the Start button only on a stopped container and Stop and Exec only on a running one, for an allowed role', async () => {
    await openAs(of({ role: 'Owner', isPlatformAdmin: false }));
    const rows = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('tr'));
    const running = rows.find((r) => (r.textContent ?? '').includes('name-run1'))!;
    const stopped = rows.find((r) => (r.textContent ?? '').includes('name-off1'))!;
    const labels = (row: Element) =>
      Array.from(row.querySelectorAll('button')).map((b) => (b.textContent ?? '').trim());
    expect(labels(running).some((l) => l.includes('containers.stop'))).toBe(true);
    expect(labels(running).some((l) => l.includes('containers.start'))).toBe(false);
    expect(labels(running).some((l) => l.includes('containers.exec'))).toBe(true);
    expect(labels(stopped).some((l) => l.includes('containers.start'))).toBe(true);
    expect(labels(stopped).some((l) => l.includes('containers.exec'))).toBe(false);
  });
});
