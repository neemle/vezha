import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ComponentRef, provideZonelessChangeDetection } from '@angular/core';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import en from '../../../../../public/assets/i18n/en.json';
import { SeriesRow, SeriesTableComponent } from './series-table.component';

const rows: SeriesRow[] = [
  {
    key: 'cpu.total_pct',
    label: 'Total average (%)',
    unitSymbol: '%',
    color: '#4dd0e1',
    visible: true,
    hasData: true,
    stats: { count: 3, min: 1.5, max: 99, avg: 40.123456, last: 12 },
  },
  {
    key: 'net.rx_kib_s',
    label: 'Receive rate (KiB/s)',
    unitSymbol: 'KiB/s',
    color: '#ff9800',
    visible: false,
    hasData: true,
    stats: { count: 1, min: 0, max: 0, avg: 0, last: 0 },
  },
  {
    key: 'old.metric',
    label: 'Metric',
    unitSymbol: '',
    color: '#66bb6a',
    visible: true,
    hasData: false,
    stats: null,
  },
];

describe('SeriesTableComponent', () => {
  let fixture: ComponentFixture<SeriesTableComponent>;
  let ref: ComponentRef<SeriesTableComponent>;
  let toggled: string[];
  let removed: string[];

  const el = (): HTMLElement => fixture.nativeElement as HTMLElement;
  const bodyRows = (): HTMLTableRowElement[] => Array.from(el().querySelectorAll('tbody tr'));

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [SeriesTableComponent, TranslateModule.forRoot()],
      providers: [provideZonelessChangeDetection()],
    }).compileComponents();
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', en);
    translate.use('en');
    fixture = TestBed.createComponent(SeriesTableComponent);
    ref = fixture.componentRef;
    ref.setInput('rows', rows);
    toggled = [];
    removed = [];
    fixture.componentInstance.toggled.subscribe((k) => toggled.push(k));
    fixture.componentInstance.removed.subscribe((k) => removed.push(k));
    fixture.detectChanges();
  });

  it('lists one row per series with its label, key, unit and statistics', () => {
    expect(bodyRows().length).toBe(3);
    const first = bodyRows()[0];
    expect(first.querySelector('.series-label')?.textContent).toBe('Total average (%)');
    expect(first.querySelector('.series-key')?.textContent).toBe('cpu.total_pct');
    const cells = Array.from(first.querySelectorAll('td')).map((c) => c.textContent?.trim());
    expect(cells.slice(0, 5)).toEqual(['%', '1.5', '40.12', '99', '12']);
  });

  it('prints a dash for a series with no statistics and says it has no data', () => {
    const last = bodyRows()[2];
    expect(Array.from(last.querySelectorAll('td.num')).map((c) => c.textContent?.trim())).toEqual(['-', '-', '-', '-']);
    expect(last.textContent).toContain('No data in this range');
  });

  it('shows a hidden series with the toggle off', () => {
    const toggles = Array.from(el().querySelectorAll<HTMLButtonElement>('.legend-toggle'));
    expect(toggles.map((b) => b.getAttribute('aria-pressed'))).toEqual(['true', 'false', 'true']);
    expect(bodyRows()[1].classList.contains('hidden-series')).toBe(true);
  });

  it('emits the key when the legend toggle or the remove button is pressed', () => {
    el().querySelectorAll<HTMLButtonElement>('.legend-toggle')[1].click();
    el().querySelectorAll<HTMLButtonElement>('.remove')[0].click();
    expect(toggled).toEqual(['net.rx_kib_s']);
    expect(removed).toEqual(['cpu.total_pct']);
  });

  it('draws nothing for no rows', () => {
    ref.setInput('rows', []);
    fixture.detectChanges();
    expect(bodyRows().length).toBe(0);
  });

  it('does not turn a hostile key into markup', () => {
    ref.setInput('rows', [{ ...rows[0], key: '<img src=x onerror=alert(1)>', label: '<b>x</b>' }]);
    fixture.detectChanges();
    expect(el().querySelector('img')).toBeNull();
    expect(el().querySelector('b')).toBeNull();
    expect(el().querySelector('.series-key')?.textContent).toBe('<img src=x onerror=alert(1)>');
  });

  describe('accessibility (WCAG 2.1 AA, structural)', () => {
    it('is a table with a caption, column headers with scope and row headers', () => {
      expect(el().querySelector('caption')?.textContent).toContain('Selected series');
      const heads = Array.from(el().querySelectorAll('thead th'));
      expect(heads.length).toBe(7);
      expect(heads.every((h) => h.getAttribute('scope') === 'col')).toBe(true);
      expect(Array.from(el().querySelectorAll('tbody th')).every((h) => h.getAttribute('scope') === 'row')).toBe(true);
    });

    it('names the toggle and the remove button by series, with the state in aria-pressed', () => {
      const toggle = el().querySelector('.legend-toggle') as HTMLButtonElement;
      // QA F-5: the name stays the same in both states (an aria-pressed toggle whose name flips
      // between "Hide" and "Show" reads as "Hide X, pressed" and says the opposite of its state)
      expect(toggle.getAttribute('aria-label')).toBe('Show cpu.total_pct on the chart');
      expect(toggle.getAttribute('aria-pressed')).toBe('true');
      const hidden = el().querySelectorAll('.legend-toggle')[1];
      expect(hidden.getAttribute('aria-label')).toBe('Show net.rx_kib_s on the chart');
      expect(hidden.getAttribute('aria-pressed')).toBe('false');
      expect((el().querySelector('.remove') as HTMLElement).getAttribute('aria-label')).toBe('Remove cpu.total_pct');
    });

    it('uses real buttons that are in the tab order, and hides the colour swatch from assistive technology', () => {
      for (const b of Array.from(el().querySelectorAll('button'))) {
        expect(b.type).toBe('button');
        expect(b.tabIndex).toBe(0);
      }
      expect(el().querySelector('.swatch')?.getAttribute('aria-hidden')).toBe('true');
    });

    it('does not rely on colour alone: the key text is printed, a hidden series is struck through', () => {
      expect(el().querySelector('.series-key')?.textContent?.length).toBeGreaterThan(0);
      expect(bodyRows()[1].querySelector('.series-label')).not.toBeNull();
      expect(bodyRows()[1].classList.contains('hidden-series')).toBe(true);
    });

    it('lets a keyboard user scroll a wide table: the scroll region is focusable and named', () => {
      const region = el().querySelector('[role="region"]') as HTMLElement;
      expect(region.tabIndex).toBe(0);
      expect(region.getAttribute('aria-label')).toBe('Selected series with their statistics');
    });
  });
});
