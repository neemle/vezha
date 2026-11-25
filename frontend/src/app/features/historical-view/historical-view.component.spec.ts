import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ComponentRef, provideZonelessChangeDetection } from '@angular/core';
import { NEVER, of } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { HistoricalViewComponent } from './historical-view.component';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import { AuthService } from '../../core/auth/auth.service';

/** An EventSource the test drives by hand: the real one needs a server. */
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

  emit(data: unknown): void {
    this.onmessage?.({ data: JSON.stringify(data) } as MessageEvent);
  }

  fail(): void {
    this.onerror?.();
  }
}

const SERVER = { id: 's1', name: 'srv', hostname: 'srv.example', clusterId: 'c1' };

const chunk = (index: number, withMetrics: boolean) => ({
  chunk: index,
  totalChunks: 4,
  done: false,
  metrics: withMetrics
    ? [
        {
          bucket: '2026-01-01T00:00:00Z',
          metricKey: 'cpu.usage',
          avg: 1,
          min: 0,
          max: 2,
        },
      ]
    : [],
});

describe('HistoricalViewComponent: a stream that ends without its done event', () => {
  let fixture: ComponentFixture<HistoricalViewComponent>;
  let component: HistoricalViewComponent;

  const text = (): string => fixture.nativeElement.textContent as string;
  const alert = (): HTMLElement | null =>
    fixture.nativeElement.querySelector('.incomplete-message');
  const source = (): FakeEventSource =>
    FakeEventSource.instances[FakeEventSource.instances.length - 1];

  beforeEach(async () => {
    FakeEventSource.instances = [];
    vi.stubGlobal('EventSource', FakeEventSource);
    // a stream that fails before any data asks the server's detail route why (access-probe): 500, no verdict
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(null, { status: 500 })));

    await TestBed.configureTestingModule({
      imports: [HistoricalViewComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        {
          provide: ServerService,
          // the range never answers: these tests are about the stream, not the range picker
          useValue: { getById: () => of(SERVER), getMetricsRange: () => NEVER },
        },
        // No cluster answer: no chart group is active, so no canvas is needed.
        { provide: ClusterService, useValue: { getById: () => NEVER } },
        // The session is the cookie: the view reads no token (F-H1), it only refreshes on a 401.
        {
          provide: AuthService,
          useValue: { refreshSession: vi.fn().mockResolvedValue('denied'), login: vi.fn() },
        },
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

  it('keeps the partial chart and says the history is incomplete', async () => {
    component.loadData();
    source().emit(chunk(0, true));
    source().emit(chunk(1, true));
    source().fail();
    fixture.detectChanges();
    await fixture.whenStable();

    expect(component.incomplete()).toBe(true);
    expect(alert()).not.toBeNull();
    expect(component.errorMessage()).toBe('');
    expect(component.chartsReady()).toBe(true);
    expect(component.fetching()).toBe(false);
    // the page stays: the controls are still there and the view is not replaced by an error
    expect(text()).not.toContain('Failed to load historical metrics.');
    expect(fixture.nativeElement.querySelector('.charts-grid')).not.toBeNull();
  });

  it('opens the stream with the session cookie and no token in the URL (F-H1)', () => {
    component.loadData();
    expect(source().init?.withCredentials).toBe(true);
    expect(source().url).not.toMatch(/token/i);
    expect(source().url).toContain('/api/clusters/c1/servers/s1/historical-metrics-stream?');
  });

  it('closes the stream and does not open another one', () => {
    component.loadData();
    source().emit(chunk(0, true));
    source().fail();

    expect(FakeEventSource.instances.length).toBe(1);
    expect(source().closed).toBe(true);
  });

  it('shows no such message for a stream that finished with done', async () => {
    component.loadData();
    source().emit(chunk(0, true));
    source().emit({ chunk: 4, totalChunks: 4, metrics: [], done: true });
    fixture.detectChanges();
    await fixture.whenStable();

    expect(component.incomplete()).toBe(false);
    expect(alert()).toBeNull();
    expect(component.loadProgress()).toBe(100);
    expect(source().closed).toBe(true);
  });

  it('keeps the plain load error when no data had arrived', async () => {
    component.loadData();
    source().emit(chunk(0, false));
    source().fail();
    fixture.detectChanges();
    await fixture.whenStable();

    expect(component.incomplete()).toBe(false);
    expect(component.errorMessage()).toBe('Failed to load historical metrics.');
    expect(source().closed).toBe(true);
  });

  it('clears the message when the history is loaded again', async () => {
    component.loadData();
    source().emit(chunk(0, true));
    source().fail();
    expect(component.incomplete()).toBe(true);

    component.loadData();
    fixture.detectChanges();
    await fixture.whenStable();

    expect(FakeEventSource.instances.length).toBe(2);
    expect(component.incomplete()).toBe(false);
    expect(alert()).toBeNull();
  });
});
