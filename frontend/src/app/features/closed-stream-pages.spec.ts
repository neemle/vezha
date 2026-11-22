import { Type } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { TranslateModule } from '@ngx-translate/core';
import { of } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { ServerService } from '../core/api/server.service';
import { ProcessFavoriteService } from '../core/api/process-favorite.service';
import { ProcessListComponent } from './processes/process-list.component';
import { ServiceListComponent } from './services/service-list.component';
import { StreamWebComponent } from './stream-web/stream-web.component';
import { WebStatsComponent } from './web-stats/web-stats.component';

/**
 * VEZHA-221: the same "EventSource ended CLOSED" screens as the container list
 * (see container-list.component.spec.ts): a revoked user must read "access
 * revoked", not the licence error; any other probe result keeps the licence
 * message exactly as before. One revoked case and one unchanged case per page.
 */
interface ClosedStreamPage {
  accessRevoked(): boolean;
  licenseError(): boolean;
}

const CASE_TIMEOUT_MS = 20_000;
const WARM_UP_TIMEOUT_MS = 60_000;

describe('live-telemetry pages whose stream ends CLOSED (VEZHA-221)', { timeout: CASE_TIMEOUT_MS }, () => {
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
    /** The browser gave up after a refusal. */
    refuse() { this.readyState = FakeEventSource.CLOSED; this.onerror?.(); }
  }

  const pages: { name: string; component: Type<ClosedStreamPage>; licenseKey: string }[] = [
    { name: 'process list', component: ProcessListComponent, licenseKey: 'processes.licenseRequired' },
    { name: 'service list', component: ServiceListComponent, licenseKey: 'services.licenseRequired' },
    { name: 'web stats', component: WebStatsComponent, licenseKey: 'webStats.licenseRequired' },
    { name: 'stream web', component: StreamWebComponent, licenseKey: 'streamWeb.licenseRequired' },
  ];

  const PROBE_URL = '/api/clusters/c1/servers/s1';
  let fetchMock: ReturnType<typeof vi.fn>;

  function answer(status: number, contentType: string | null = 'application/json'): Response {
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: { get: (name: string) => (name.toLowerCase() === 'content-type' ? contentType : null) },
      body: null,
    } as unknown as Response;
  }

  async function mount(component: Type<ClosedStreamPage>): Promise<ComponentFixture<ClosedStreamPage>> {
    await TestBed.configureTestingModule({
      imports: [component, TranslateModule.forRoot()],
      providers: [
        provideRouter([]),
        { provide: NzModalService, useValue: { confirm: vi.fn() } },
        { provide: NzMessageService, useValue: { success: vi.fn(), error: vi.fn() } },
        {
          provide: ServerService,
          useValue: {
            getById: vi.fn().mockReturnValue(
              of({ id: 's1', clusterId: 'c1', name: 'srv', hostname: 'h', alias: null }),
            ),
          },
        },
        {
          provide: ProcessFavoriteService,
          useValue: { getByCluster: vi.fn().mockReturnValue(of([])), create: vi.fn(), delete: vi.fn() },
        },
      ],
    }).compileComponents();
    const fixture = TestBed.createComponent(component);
    fixture.componentRef.setInput('clusterId', 'c1');
    fixture.componentRef.setInput('serverId', 's1');
    fixture.detectChanges();
    await vi.advanceTimersByTimeAsync(0);
    fixture.detectChanges();
    return fixture;
  }

  function setUp(): void {
    FakeEventSource.instances = [];
    fetchMock = vi.fn();
    vi.useFakeTimers();
    vi.stubGlobal('EventSource', FakeEventSource);
    vi.stubGlobal('fetch', fetchMock);
  }

  function tearDown(): void {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  }

  beforeEach(setUp);
  afterEach(tearDown);

  for (const page of pages) {
    describe(page.name, () => {
      // The FIRST mount of each page in a worker pays the lazy-load and JIT cost, 3-10x a warm
      // mount, and under CPU load (cargo beside containers, load average 20+) it crossed the 5 s
      // default. Pay it once here, outside the budget of any assertion; the cases keep a ceiling
      // a loaded host cannot reach. Neither changes what is asserted.
      beforeAll(async () => {
        setUp();
        try {
          fetchMock.mockResolvedValue(answer(200));
          (await mount(page.component)).destroy();
          TestBed.resetTestingModule();
        } finally {
          tearDown();
        }
      }, WARM_UP_TIMEOUT_MS);

      it('a 403 probe after CLOSED shows the revoked card and NOT the licence error', async () => {
        fetchMock.mockResolvedValue(answer(403));
        const fixture = await mount(page.component);
        expect(FakeEventSource.instances).toHaveLength(1);

        FakeEventSource.instances[0].refuse();
        await vi.advanceTimersByTimeAsync(0);
        fixture.detectChanges();

        const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
        expect(fetchMock).toHaveBeenCalledTimes(1);
        expect(fetchMock.mock.calls[0][0]).toBe(PROBE_URL);
        expect(fixture.componentInstance.accessRevoked()).toBe(true);
        expect(fixture.componentInstance.licenseError()).toBe(false);
        expect(text).toContain('accessRevoked.title');
        expect(text).not.toContain(page.licenseKey);
      });

      it('any other probe result keeps the licence error unchanged', async () => {
        fetchMock.mockResolvedValue(answer(200));
        const fixture = await mount(page.component);

        FakeEventSource.instances[0].refuse();
        FakeEventSource.instances[0].refuse(); // one probe however often it reports
        await vi.advanceTimersByTimeAsync(0);
        fixture.detectChanges();

        const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
        expect(fetchMock).toHaveBeenCalledTimes(1);
        expect(fixture.componentInstance.accessRevoked()).toBe(false);
        expect(fixture.componentInstance.licenseError()).toBe(true);
        expect(text).toContain(page.licenseKey);
        expect(text).not.toContain('accessRevoked.title');
      });
    });
  }
});
