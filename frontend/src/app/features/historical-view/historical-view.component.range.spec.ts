import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ComponentRef, provideZonelessChangeDetection } from '@angular/core';
import { NEVER, Observable, Subject, of, throwError } from 'rxjs';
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

  constructor(
    readonly url: string,
    readonly init?: { withCredentials?: boolean },
  ) {
    FakeEventSource.instances.push(this);
  }

  close(): void {}

  emit(data: unknown): void {
    this.onmessage?.({ data: JSON.stringify(data) } as MessageEvent);
  }
}

const SERVER = { id: 's1', name: 'srv', hostname: 'srv.example', clusterId: 'c1' };

/** The local `YYYY-MM-DD` of an instant: what a date input shows for it. */
const localDay = (iso: string): string => {
  const d = new Date(iso);
  return [
    d.getFullYear(),
    String(d.getMonth() + 1).padStart(2, '0'),
    String(d.getDate()).padStart(2, '0'),
  ].join('-');
};

/**
 * VEZHA-20: the historical view asks the server for the range it has history for, disables the
 * presets longer than it, offers a custom from/to range inside it and says so when there is none.
 */
describe('HistoricalViewComponent: the available range (VEZHA-20)', () => {
  const EARLIEST = '2026-01-01T12:00:00.000Z';
  const LATEST = '2026-01-11T12:00:00.000Z';
  const HOUR = 3_600_000;

  let fixture: ComponentFixture<HistoricalViewComponent>;
  let component: HistoricalViewComponent;
  let getMetricsRange: ReturnType<typeof vi.fn>;

  const source = (): FakeEventSource =>
    FakeEventSource.instances[FakeEventSource.instances.length - 1];
  const query = (): URLSearchParams =>
    new URL(source().url, 'http://localhost').searchParams;
  const input = (cls: string): HTMLInputElement | null =>
    fixture.nativeElement.querySelector(`input.${cls}`);
  const loadButton = (): HTMLButtonElement =>
    fixture.nativeElement.querySelector('button[nz-button]');
  const settle = async (): Promise<void> => {
    fixture.detectChanges();
    await fixture.whenStable();
  };
  const typeDay = async (cls: string, value: string): Promise<void> => {
    const el = input(cls)!;
    el.value = value;
    el.dispatchEvent(new Event('change'));
    await settle();
  };
  const chooseCustom = async (): Promise<void> => {
    component.selectedTimeRange.set(component.customRange);
    await settle();
  };

  const open = async (
    range: Observable<unknown>,
    perServer?: (clusterId: string, serverId: string) => Observable<unknown>,
  ): Promise<void> => {
    FakeEventSource.instances = [];
    vi.stubGlobal('EventSource', FakeEventSource);
    getMetricsRange = vi.fn((c: string, s: string) => (perServer ? perServer(c, s) : range));
    await TestBed.configureTestingModule({
      imports: [HistoricalViewComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        {
          provide: ServerService,
          useValue: { getById: () => of(SERVER), getMetricsRange },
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
    await settle();
  };

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('asks for the range of the server when the view opens', async () => {
    await open(of({ earliest: EARLIEST, latest: LATEST }));

    expect(getMetricsRange).toHaveBeenCalledTimes(1);
    expect(getMetricsRange).toHaveBeenCalledWith('c1', 's1');
  });

  it('constrains the custom date inputs to [earliest, latest]', async () => {
    await open(of({ earliest: EARLIEST, latest: LATEST }));
    await chooseCustom();

    for (const cls of ['range-from', 'range-to']) {
      expect(input(cls)).not.toBeNull();
      expect(input(cls)!.min).toBe(localDay(EARLIEST));
      expect(input(cls)!.max).toBe(localDay(LATEST));
    }
    // the inputs start on the whole history
    expect(input('range-from')!.value).toBe(localDay(EARLIEST));
    expect(input('range-to')!.value).toBe(localDay(LATEST));
  });

  it('shows no date inputs while a preset is chosen', async () => {
    await open(of({ earliest: EARLIEST, latest: LATEST }));

    expect(input('range-from')).toBeNull();
    expect(input('range-to')).toBeNull();
  });

  it('disables the presets longer than the available span', async () => {
    // 10 days of history: 1 h, 6 h, 24 h and 7 d fit, 30 d does not
    await open(of({ earliest: EARLIEST, latest: LATEST }));

    const disabled = Object.fromEntries(
      component.timeRangeOptions.map((o) => [o.hours, component.presetDisabled(o.hours)]),
    );
    expect(disabled).toEqual({ 1: false, 6: false, 24: false, 168: false, 720: true });
  });

  it('disables a preset exactly when it is longer than the span, not when it is equal', async () => {
    await open(
      of({
        earliest: new Date(Date.parse(LATEST) - 6 * HOUR).toISOString(),
        latest: LATEST,
      }),
    );

    expect(component.presetDisabled(6)).toBe(false);
    expect(component.presetDisabled(24)).toBe(true);
  });

  it('starts on the custom range when no preset fits the history', async () => {
    await open(
      of({
        earliest: new Date(Date.parse(LATEST) - 20 * 60_000).toISOString(),
        latest: LATEST,
      }),
    );

    for (const opt of component.timeRangeOptions) {
      expect(component.presetDisabled(opt.hours)).toBe(true);
    }
    expect(component.selectedTimeRange()).toBe(component.customRange);
    expect(input('range-from')).not.toBeNull();
  });

  it('keeps the default preset when the history is long enough for it', async () => {
    await open(of({ earliest: EARLIEST, latest: LATEST }));

    expect(component.selectedTimeRange()).toBe(1);
  });

  it('shows the no-data state and loads nothing when both bounds are null', async () => {
    await open(of({ earliest: null, latest: null }));

    expect(component.noRange()).toBe(true);
    expect(fixture.nativeElement.querySelector('.no-range')).not.toBeNull();
    expect(fixture.nativeElement.textContent).toContain('historical.noRangeHint');
    expect(loadButton().disabled).toBe(true);
    component.loadData();
    expect(FakeEventSource.instances.length).toBe(0);
  });

  it('shows no no-data state for a server that has a range', async () => {
    await open(of({ earliest: EARLIEST, latest: LATEST }));

    expect(component.noRange()).toBe(false);
    expect(fixture.nativeElement.querySelector('.no-range')).toBeNull();
    expect(loadButton().disabled).toBe(false);
  });

  it('asks for the chosen days as from and to, whole local days', async () => {
    await open(of({ earliest: EARLIEST, latest: LATEST }));
    await chooseCustom();
    await typeDay('range-from', '2026-01-05');
    await typeDay('range-to', '2026-01-07');

    component.loadData();

    expect(query().get('from')).toBe(new Date(2026, 0, 5, 0, 0, 0, 0).toISOString());
    expect(query().get('to')).toBe(new Date(2026, 0, 7, 23, 59, 59, 999).toISOString());
    expect(query().get('intervalMinutes')).toBe('1');
    expect(query().get('token')).toBeNull(); // the cookie is the credential (F-H1)
  });

  it('cuts the custom range to the history at both ends', async () => {
    await open(of({ earliest: EARLIEST, latest: LATEST }));
    await chooseCustom();

    component.loadData();

    // the first and the last day, whole: the request stays inside [earliest, latest]
    expect(query().get('from')).toBe(EARLIEST);
    expect(query().get('to')).toBe(LATEST);
  });

  it('pulls a day outside the history back to its nearer bound', async () => {
    await open(of({ earliest: EARLIEST, latest: LATEST }));
    await chooseCustom();

    await typeDay('range-from', '2025-06-01');
    await typeDay('range-to', '2027-06-01');

    expect(component.customFrom()).toBe(localDay(EARLIEST));
    expect(component.customTo()).toBe(localDay(LATEST));
    expect(input('range-from')!.value).toBe(localDay(EARLIEST));
  });

  it('refuses a custom range that ends before it starts', async () => {
    await open(of({ earliest: EARLIEST, latest: LATEST }));
    await chooseCustom();
    await typeDay('range-from', '2026-01-08');
    await typeDay('range-to', '2026-01-04');

    expect(component.customInvalid()).toBe(true);
    expect(loadButton().disabled).toBe(true);
    component.loadData();
    expect(FakeEventSource.instances.length).toBe(0);
  });

  it('counts a preset back from the newest data', async () => {
    await open(of({ earliest: EARLIEST, latest: LATEST }));
    component.selectedTimeRange.set(6);

    component.loadData();

    expect(query().get('to')).toBe(LATEST);
    expect(query().get('from')).toBe(new Date(Date.parse(LATEST) - 6 * HOUR).toISOString());
  });

  // The stream route reads `from` / `to` as RFC 3339 instants (a `Z` or an offset, fractions of a
  // second allowed; anything else is a 400 and the view would show a failed load).
  const RFC3339_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;

  it('sends from and to as RFC 3339 instants under the names the stream reads', async () => {
    await open(of({ earliest: EARLIEST, latest: LATEST }));

    // a preset
    component.selectedTimeRange.set(24);
    component.loadData();
    const names = query()
      .toString()
      .split('&')
      .map((pair) => pair.split('=')[0])
      .sort();
    expect(names).toEqual(['from', 'intervalMinutes', 'to']); // no token parameter (F-H1)
    expect(query().get('from')).toMatch(RFC3339_UTC);
    expect(query().get('to')).toMatch(RFC3339_UTC);

    // a custom range
    await chooseCustom();
    await typeDay('range-from', '2026-01-05');
    await typeDay('range-to', '2026-01-07');
    component.loadData();
    expect(query().get('from')).toMatch(RFC3339_UTC);
    expect(query().get('to')).toMatch(RFC3339_UTC);
    expect(Date.parse(query().get('from')!)).toBeLessThan(Date.parse(query().get('to')!));
  });

  it('asks for days older than the raw window when the history is that long', async () => {
    // 30 days of aggregate history: the longest presets are offered and ask for days the raw
    // table (7 days) no longer holds, which the stream now delivers
    const earliest = '2026-02-08T12:07:00.000Z';
    const latest = '2026-03-09T12:07:30.000Z';
    await open(of({ earliest, latest }));

    expect(component.presetDisabled(720)).toBe(true); // 30 days is longer than the 29 days and a bit
    expect(component.presetDisabled(168)).toBe(false);
    component.selectedTimeRange.set(168);
    component.loadData();
    expect(query().get('to')).toBe(latest);
    expect(Date.parse(latest) - Date.parse(query().get('from')!)).toBe(168 * HOUR);

    await chooseCustom();
    await typeDay('range-from', localDay(earliest));
    await typeDay('range-to', localDay(earliest));
    component.loadData();
    expect(Date.parse(query().get('to')!)).toBeLessThan(Date.parse(latest) - 20 * 24 * HOUR);
    expect(Date.parse(query().get('from')!)).toBeGreaterThanOrEqual(Date.parse(earliest));
  });

  it('keeps only the buckets inside the requested range', async () => {
    await open(of({ earliest: EARLIEST, latest: LATEST }));
    component.selectedTimeRange.set(6);
    component.loadData();
    const bucket = (at: string) => ({
      bucket: at,
      metricKey: 'cpu.usage',
      avg: 1,
      min: 0,
      max: 2,
    });
    source().emit({
      chunk: 0,
      totalChunks: 1,
      done: false,
      metrics: [
        bucket('2026-01-05T00:00:00Z'), // days before the 6 h window
        bucket('2026-01-11T07:00:00Z'), // inside it
        bucket('2026-01-11T12:00:00Z'), // its last instant
      ],
    });

    const kept = (component as unknown as { accumulatedMetrics: { bucket: string }[] })
      .accumulatedMetrics;
    expect(kept.map((m) => m.bucket)).toEqual(['2026-01-11T07:00:00Z', '2026-01-11T12:00:00Z']);
  });

  it('works as before when the range cannot be loaded', async () => {
    await open(throwError(() => new Error('boom')));

    expect(component.metricsRange()).toBeNull();
    expect(component.noRange()).toBe(false);
    for (const opt of component.timeRangeOptions) {
      expect(component.presetDisabled(opt.hours)).toBe(false);
    }
    component.loadData();
    expect(query().has('from')).toBe(false);
    expect(query().has('to')).toBe(false);
  });

  it('asks for the whole local day when the same day is both from and to', async () => {
    await open(of({ earliest: EARLIEST, latest: LATEST }));
    await chooseCustom();
    await typeDay('range-from', '2026-01-05');
    await typeDay('range-to', '2026-01-05');

    expect(component.customInvalid()).toBe(false);
    component.loadData();

    expect(query().get('from')).toBe(new Date(2026, 0, 5, 0, 0, 0, 0).toISOString());
    expect(query().get('to')).toBe(new Date(2026, 0, 5, 23, 59, 59, 999).toISOString());
  });

  it('keeps the buckets stamped exactly on both ends of a custom day', async () => {
    await open(of({ earliest: EARLIEST, latest: LATEST }));
    await chooseCustom();
    await typeDay('range-from', '2026-01-05');
    await typeDay('range-to', '2026-01-05');
    component.loadData();
    const bucket = (at: Date) => ({
      bucket: at.toISOString(),
      metricKey: 'cpu.usage',
      avg: 1,
      min: 0,
      max: 2,
    });
    const first = new Date(2026, 0, 5, 0, 0, 0, 0);
    const last = new Date(2026, 0, 5, 23, 59, 0, 0);
    source().emit({
      chunk: 0,
      totalChunks: 1,
      done: false,
      metrics: [
        bucket(new Date(first.getTime() - 60_000)), // the minute before the day
        bucket(first),
        bucket(last),
        bucket(new Date(last.getTime() + 60_000)), // the first minute of the next day
      ],
    });

    const kept = (component as unknown as { accumulatedMetrics: { bucket: string }[] })
      .accumulatedMetrics;
    expect(kept.map((m) => m.bucket)).toEqual([first.toISOString(), last.toISOString()]);
  });

  it('asks again when the server changes and drops the range of the one left behind', async () => {
    const first = new Subject<unknown>();
    const second = new Subject<unknown>();
    await open(NEVER, (_c, s) => (s === 's1' ? first : second));
    expect(getMetricsRange).toHaveBeenCalledWith('c1', 's1');

    fixture.componentRef.setInput('serverId', 's2');
    await settle();
    expect(getMetricsRange).toHaveBeenCalledWith('c1', 's2');

    // the answer of the server left behind arrives late: it must not become the range shown
    first.next({ earliest: EARLIEST, latest: LATEST });
    await settle();
    expect(component.metricsRange()).toBeNull();

    second.next({ earliest: null, latest: null });
    await settle();
    expect(component.noRange()).toBe(true);
  });

  it('shows the range of the new server, not the one of the server left behind', async () => {
    const other = { earliest: '2026-01-10T12:00:00.000Z', latest: LATEST };
    await open(NEVER, (_c, s) => of(s === 's1' ? { earliest: EARLIEST, latest: LATEST } : other));
    expect(component.customMin()).toBe(localDay(EARLIEST));

    fixture.componentRef.setInput('serverId', 's2');
    await settle();

    expect(component.metricsRange()).toEqual(other);
    expect(component.customMin()).toBe(localDay(other.earliest));
    expect(component.customFrom()).toBe(localDay(other.earliest));
  });

  it('stops listening for the range when the view is destroyed', async () => {
    let listening = 0;
    const pending = new Observable<unknown>(() => {
      listening++;
      return () => {
        listening--;
      };
    });
    await open(pending);
    expect(listening).toBe(1);

    fixture.destroy();

    expect(listening).toBe(0);
  });
});
