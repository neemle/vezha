import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { TranslateModule } from '@ngx-translate/core';
import { of } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { ContainerListComponent } from './container-list.component';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';

/**
 * VEZHA-221: when the live stream of the container list ends CLOSED (the
 * browser got a refusal and hides which), the screen asks the server's detail
 * route once. A revoked user must read "access revoked", not the licence error.
 */
describe('ContainerListComponent closed live stream (VEZHA-221)', () => {
  class FakeEventSource {
    static readonly CONNECTING = 0;
    static readonly OPEN = 1;
    static readonly CLOSED = 2;
    static instances: FakeEventSource[] = [];
    readyState = FakeEventSource.CONNECTING;
    onopen: (() => void) | null = null;
    onmessage: ((ev: unknown) => void) | null = null;
    onerror: (() => void) | null = null;
    constructor(public url: string, public init?: unknown) { FakeEventSource.instances.push(this); }
    close() { this.readyState = FakeEventSource.CLOSED; }
    /** The browser gave up after a refusal (e.g. the reconnect got a 403). */
    refuse() { this.readyState = FakeEventSource.CLOSED; this.onerror?.(); }
    /** A dropped connection the browser is retrying by itself. */
    drop() { this.readyState = FakeEventSource.CONNECTING; this.onerror?.(); }
  }

  const PROBE_URL = '/api/clusters/c1/servers/s1';
  let fixture: ComponentFixture<ContainerListComponent>;
  let fetchMock: ReturnType<typeof vi.fn>;

  function answer(status: number, contentType: string | null = 'application/json'): Response {
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: { get: (name: string) => (name.toLowerCase() === 'content-type' ? contentType : null) },
      body: null,
    } as unknown as Response;
  }

  const text = () => (fixture.nativeElement as HTMLElement).textContent ?? '';

  async function settle() {
    await vi.advanceTimersByTimeAsync(0);
    fixture.detectChanges();
  }

  beforeEach(async () => {
    FakeEventSource.instances = [];
    fetchMock = vi.fn();
    vi.useFakeTimers();
    vi.stubGlobal('EventSource', FakeEventSource);
    vi.stubGlobal('fetch', fetchMock);

    await TestBed.configureTestingModule({
      imports: [ContainerListComponent, TranslateModule.forRoot()],
      providers: [
        provideRouter([]),
        { provide: NzModalService, useValue: { confirm: vi.fn() } },
        { provide: NzMessageService, useValue: { success: vi.fn(), error: vi.fn() } },
        {
          provide: ServerService,
          useValue: { getById: vi.fn().mockReturnValue(of({ id: 's1', clusterId: 'c1', name: 'srv', hostname: 'h', alias: null })) },
        },
        {
          provide: ClusterService,
          useValue: { getMyRole: vi.fn().mockReturnValue(of({ role: 'Viewer', isPlatformAdmin: false })) },
        },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(ContainerListComponent);
    fixture.componentRef.setInput('clusterId', 'c1');
    fixture.componentRef.setInput('serverId', 's1');
    fixture.detectChanges();
    await settle();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('opens the live stream and shows the list while it is healthy', () => {
    expect(FakeEventSource.instances).toHaveLength(1);
    expect(text()).not.toContain('accessRevoked.title');
    expect(text()).not.toContain('containers.licenseRequired');
  });

  for (const status of [403, 404]) {
    it(`a ${status} probe after CLOSED shows the revoked message and NOT the licence error`, async () => {
      fetchMock.mockResolvedValue(answer(status));
      FakeEventSource.instances[0].refuse();
      await settle();

      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(fetchMock.mock.calls[0][0]).toBe(PROBE_URL);
      expect(fixture.componentInstance.accessRevoked()).toBe(true);
      expect(fixture.componentInstance.licenseError()).toBe(false);
      expect(text()).toContain('accessRevoked.title');
      expect(text()).toContain('accessRevoked.hint');
      expect(text()).not.toContain('containers.licenseRequired');
    });
  }

  it('a probe that finds the server still readable keeps the licence error (a real licence refusal)', async () => {
    fetchMock.mockResolvedValue(answer(200));
    FakeEventSource.instances[0].refuse();
    await settle();

    expect(fixture.componentInstance.accessRevoked()).toBe(false);
    expect(fixture.componentInstance.licenseError()).toBe(true);
    expect(text()).toContain('containers.licenseRequired');
    expect(text()).not.toContain('accessRevoked.title');
  });

  it('a probe that fails (network error / 5xx / proxy HTML 403) never claims a revocation', async () => {
    for (const outcome of [
      () => Promise.reject(new TypeError('Failed to fetch')),
      () => Promise.resolve(answer(503)),
      () => Promise.resolve(answer(403, 'text/html')),
    ]) {
      fetchMock.mockReset();
      fetchMock.mockImplementation(outcome);
      fixture.destroy();
      fixture = TestBed.createComponent(ContainerListComponent);
      fixture.componentRef.setInput('clusterId', 'c1');
      fixture.componentRef.setInput('serverId', 's1');
      fixture.detectChanges();
      await settle();
      FakeEventSource.instances[FakeEventSource.instances.length - 1].refuse();
      await settle();
      expect(fixture.componentInstance.accessRevoked()).toBe(false);
      expect(text()).not.toContain('accessRevoked.title');
    }
  });

  it('a dropped stream the browser is retrying (CONNECTING) is not probed', async () => {
    FakeEventSource.instances[0].drop();
    await settle();
    expect(fetchMock).not.toHaveBeenCalled();
    expect(fixture.componentInstance.accessRevoked()).toBe(false);
    expect(fixture.componentInstance.licenseError()).toBe(false);
  });

  it('probes once however often the closed source reports the error', async () => {
    fetchMock.mockResolvedValue(answer(403));
    const source = FakeEventSource.instances[0];
    source.refuse();
    source.refuse();
    await settle();
    source.refuse();
    await settle();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('leaving the page while the probe is pending sets nothing and throws nothing', async () => {
    let settleFetch: (r: Response) => void = () => undefined;
    fetchMock.mockImplementation(() => new Promise<Response>((resolve) => { settleFetch = resolve; }));
    const component = fixture.componentInstance;
    FakeEventSource.instances[0].refuse();
    await settle();
    fixture.destroy();
    settleFetch(answer(403));
    await vi.advanceTimersByTimeAsync(10_000);
    expect(component.accessRevoked()).toBe(false);
    expect(component.licenseError()).toBe(false);
  });
});
