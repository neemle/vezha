import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ComponentRef, provideZonelessChangeDetection } from '@angular/core';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { NEVER, of } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { HistoricalViewComponent } from './historical-view.component';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import { AuthService } from '../../core/auth/auth.service';

/**
 * VEZHA-23 F-H1 (found by the independent QA, FIXED in QA-fix batch 2): the Historical view on a
 * cookie session.
 *
 * Before the fix the view read `AuthService.getAccessToken()` (always null after the legacy token
 * purge), answered "Not authenticated" and never opened the stream; the other two historical specs
 * replaced AuthService with `{ getAccessToken: () => 'token' }`, a value that cannot occur, which
 * hid the bug. These specs use the REAL AuthService on a cookie session (a cached profile, no
 * localStorage token) and then a controllable one for the auth-failure path.
 *
 * Planted failures: put the token read / the `token` URL parameter back; `new EventSource(url)`
 * without `withCredentials: true`; drop the 401 recovery (`recoverFromAuthFailure`).
 */
class FakeEventSource {
  static instances: FakeEventSource[] = [];
  onmessage: ((event: MessageEvent) => void) | null = null;
  onerror: (() => void) | null = null;
  closed = false;
  constructor(
    readonly url: string,
    readonly init?: { withCredentials?: boolean },
  ) {
    FakeEventSource.instances.push(this);
  }
  close(): void {
    this.closed = true;
  }
  fail(): void {
    this.onerror?.();
  }
}

const SERVER = { id: 's1', name: 'srv', hostname: 'srv.example', clusterId: 'c1' };

// The first test of this file compiles the component with the real AuthService and ng-zorro; it took
// 11 s in a full run at load 74 to 93 (default 5 s). Only this file's limit is raised.
vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

async function flush(fixture: ComponentFixture<HistoricalViewComponent>): Promise<void> {
  for (let i = 0; i < 5; i++) {
    await Promise.resolve();
    await fixture.whenStable();
  }
}

describe('HistoricalViewComponent with the real AuthService on a cookie session (F-H1)', () => {
  let fixture: ComponentFixture<HistoricalViewComponent>;
  let component: HistoricalViewComponent;

  beforeEach(async () => {
    FakeEventSource.instances = [];
    vi.stubGlobal('EventSource', FakeEventSource);
    localStorage.clear();

    await TestBed.configureTestingModule({
      imports: [HistoricalViewComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: ServerService, useValue: { getById: () => of(SERVER), getMetricsRange: () => NEVER } },
        { provide: ClusterService, useValue: { getById: () => NEVER } },
        // AuthService: the real class (providedIn root)
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(HistoricalViewComponent);
    component = fixture.componentInstance;
    const ref: ComponentRef<HistoricalViewComponent> = fixture.componentRef;
    ref.setInput('clusterId', 'c1');
    ref.setInput('serverId', 's1');
    fixture.detectChanges();
    await fixture.whenStable();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    localStorage.clear();
  });

  it('loadData opens the stream with credentials and no token in the URL, and no error', () => {
    component.loadData();
    expect(FakeEventSource.instances.length).toBe(1);
    const es = FakeEventSource.instances[0];
    expect(es.init?.withCredentials).toBe(true);
    expect(es.url).not.toMatch(/token/i);
    expect(es.url).toContain('/api/clusters/c1/servers/s1/historical-metrics-stream?');
    expect(component.errorMessage()).toBe('');
    expect(component.fetching()).toBe(true);
  });

  it('a leftover localStorage access token is not sent anywhere: the URL carries only the interval', () => {
    localStorage.setItem('vezha_access_token', 'leftover-secret');
    component.loadData();
    const es = FakeEventSource.instances[0];
    expect(es.url).not.toContain('leftover-secret');
    expect(new URL(es.url, 'http://x').searchParams.get('token')).toBeNull();
    expect(es.url.split('?')[1].split('&').map((pair) => pair.split('=')[0])).toEqual(['intervalMinutes']);
  });
});

describe('HistoricalViewComponent: the stream is refused for want of a session (F-H1, auth-failure path)', () => {
  let fixture: ComponentFixture<HistoricalViewComponent>;
  let component: HistoricalViewComponent;
  let auth: { refreshSession: ReturnType<typeof vi.fn>; login: ReturnType<typeof vi.fn> };
  let fetchMock: ReturnType<typeof vi.fn>;

  const respond = (status: number): void => {
    fetchMock.mockResolvedValue(new Response(null, { status }));
  };

  beforeEach(async () => {
    FakeEventSource.instances = [];
    vi.stubGlobal('EventSource', FakeEventSource);
    fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    auth = {
      refreshSession: vi.fn().mockResolvedValue('ok'),
      login: vi.fn().mockResolvedValue(undefined),
    };

    await TestBed.configureTestingModule({
      imports: [HistoricalViewComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        { provide: ServerService, useValue: { getById: () => of(SERVER), getMetricsRange: () => NEVER } },
        { provide: ClusterService, useValue: { getById: () => NEVER } },
        { provide: AuthService, useValue: auth },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(HistoricalViewComponent);
    component = fixture.componentInstance;
    const ref: ComponentRef<HistoricalViewComponent> = fixture.componentRef;
    ref.setInput('clusterId', 'c1');
    ref.setInput('serverId', 's1');
    fixture.detectChanges();
    await fixture.whenStable();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('a 401 on the probe refreshes the cookie once and reopens the stream with credentials', async () => {
    respond(401);
    component.loadData();
    FakeEventSource.instances[0].fail();
    await flush(fixture);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(String(fetchMock.mock.calls[0][0])).toBe('/api/clusters/c1/servers/s1');
    expect(auth.refreshSession).toHaveBeenCalledTimes(1);
    expect(auth.login).not.toHaveBeenCalled();
    expect(FakeEventSource.instances.length).toBe(2);
    expect(FakeEventSource.instances[1].init?.withCredentials).toBe(true);
    expect(FakeEventSource.instances[1].url).not.toMatch(/token/i);
  });

  it('retries only once: a second refusal after a good refresh does not loop', async () => {
    respond(401);
    component.loadData();
    FakeEventSource.instances[0].fail();
    await flush(fixture);
    expect(FakeEventSource.instances.length).toBe(2);

    FakeEventSource.instances[1].fail();
    await flush(fixture);

    expect(FakeEventSource.instances.length).toBe(2);
    expect(auth.refreshSession).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(component.errorMessage()).toBe('Failed to load historical metrics.');
  });

  it('a denied refresh ends the session through the normal login path and opens no second stream', async () => {
    respond(401);
    auth.refreshSession.mockResolvedValue('denied');
    component.loadData();
    FakeEventSource.instances[0].fail();
    await flush(fixture);

    expect(auth.refreshSession).toHaveBeenCalledTimes(1);
    expect(auth.login).toHaveBeenCalledTimes(1);
    expect(FakeEventSource.instances.length).toBe(1);
    expect(component.errorMessage()).toBe('Failed to load historical metrics.');
  });

  it('an unavailable backend (refresh answers unavailable) keeps the plain error: no login, no second stream', async () => {
    respond(401);
    auth.refreshSession.mockResolvedValue('unavailable');
    component.loadData();
    FakeEventSource.instances[0].fail();
    await flush(fixture);

    expect(auth.login).not.toHaveBeenCalled();
    expect(FakeEventSource.instances.length).toBe(1);
    expect(component.errorMessage()).toBe('Failed to load historical metrics.');
  });

  it.each([403, 404, 500])('a %i on the probe is not an authentication failure: no refresh, no login, plain error', async (status) => {
    respond(status);
    component.loadData();
    FakeEventSource.instances[0].fail();
    await flush(fixture);

    expect(auth.refreshSession).not.toHaveBeenCalled();
    expect(auth.login).not.toHaveBeenCalled();
    expect(FakeEventSource.instances.length).toBe(1);
    expect(component.errorMessage()).toBe('Failed to load historical metrics.');
  });

  it('a failure after data had arrived is a partial chart, not an authentication question', async () => {
    respond(401);
    component.loadData();
    FakeEventSource.instances[0].onmessage?.({
      data: JSON.stringify({
        chunk: 0,
        totalChunks: 4,
        done: false,
        metrics: [{ bucket: '2026-01-01T00:00:00Z', metricKey: 'cpu.usage', avg: 1, min: 0, max: 2 }],
      }),
    } as MessageEvent);
    FakeEventSource.instances[0].fail();
    await flush(fixture);

    expect(fetchMock).not.toHaveBeenCalled();
    expect(auth.refreshSession).not.toHaveBeenCalled();
    expect(component.incomplete()).toBe(true);
  });

  it('a view destroyed while the probe is out opens nothing and refreshes nothing', async () => {
    let answer: (r: Response) => void = () => undefined;
    fetchMock.mockReturnValue(new Promise<Response>((resolve) => (answer = resolve)));
    component.loadData();
    FakeEventSource.instances[0].fail();
    fixture.destroy();
    answer(new Response(null, { status: 401 }));
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();

    expect(auth.refreshSession).not.toHaveBeenCalled();
    expect(FakeEventSource.instances.length).toBe(1);
  });
});
