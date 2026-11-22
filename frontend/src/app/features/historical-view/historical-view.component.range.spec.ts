import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ComponentRef, provideZonelessChangeDetection } from '@angular/core';
import { NEVER, Observable, of, throwError } from 'rxjs';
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

  constructor(readonly url: string) {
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

  const open = async (range: Observable<unknown>): Promise<void> => {
    FakeEventSource.instances = [];
    vi.stubGlobal('EventSource', FakeEventSource);
    getMetricsRange = vi.fn(() => range);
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
        { provide: AuthService, useValue: { getAccessToken: () => 'token' } },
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
    expect(query().get('token')).toBe('token');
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
});
