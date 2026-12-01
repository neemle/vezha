import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ComponentRef, provideZonelessChangeDetection } from '@angular/core';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import en from '../../../../../public/assets/i18n/en.json';
import { MetricPickerComponent, MetricToggle } from './metric-picker.component';

const KEYS = [
  'cpu.total_pct',
  'net.rx_kib_s',
  'net.tx_kib_s',
  'fs.free_pct',
  'mysql.threads_running',
];

describe('MetricPickerComponent', () => {
  let fixture: ComponentFixture<MetricPickerComponent>;
  let ref: ComponentRef<MetricPickerComponent>;
  let toggles: MetricToggle[];
  let cleared: number;

  const el = (): HTMLElement => fixture.nativeElement as HTMLElement;
  const boxes = (): HTMLInputElement[] =>
    Array.from(el().querySelectorAll<HTMLInputElement>('input[type="checkbox"]'));
  const box = (key: string): HTMLInputElement => {
    const found = boxes().find((b) => b.closest('label')?.textContent?.includes(key));
    if (!found) throw new Error(`no checkbox for ${key}`);
    return found;
  };
  const type = (text: string): void => {
    const input = el().querySelector<HTMLInputElement>('input[type="search"]') as HTMLInputElement;
    input.value = text;
    input.dispatchEvent(new Event('input'));
    fixture.detectChanges();
  };

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [MetricPickerComponent, TranslateModule.forRoot()],
      providers: [provideZonelessChangeDetection()],
    }).compileComponents();
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', en);
    translate.use('en');

    fixture = TestBed.createComponent(MetricPickerComponent);
    ref = fixture.componentRef;
    ref.setInput('keys', KEYS);
    ref.setInput('selected', []);
    ref.setInput('max', 3);
    toggles = [];
    cleared = 0;
    fixture.componentInstance.toggled.subscribe((t) => toggles.push(t));
    fixture.componentInstance.cleared.subscribe(() => cleared++);
    fixture.detectChanges();
  });

  it('groups the keys as the catalog groups them: catalog order first, an unknown group last', () => {
    const legends = Array.from(el().querySelectorAll('legend')).map((l) => l.textContent?.replace(/\s+/g, ' ').trim());
    expect(legends).toEqual(['CPU (1)', 'Network (2)', 'Filesystem (1)', 'Mysql (1)']);
  });

  it('shows the catalog label, the key and the unit of a metric', () => {
    const row = box('net.rx_kib_s').closest('label') as HTMLElement;
    expect(row.textContent).toContain('Receive rate (KiB/s)');
    expect(row.textContent).toContain('net.rx_kib_s');
    expect(row.textContent).toContain('KiB/s');
  });

  it('marks a key the catalog does not list, and only that one', () => {
    expect((box('mysql.threads_running').closest('label') as HTMLElement).textContent).toContain('not in catalog');
    expect((box('cpu.total_pct').closest('label') as HTMLElement).textContent).not.toContain('not in catalog');
  });

  it('filters the list as the user types, on key, label, group and unit', () => {
    type('kib_s');
    expect(boxes().length).toBe(2);
    type('filesystem');
    expect(boxes().length).toBe(1);
    type('THREADS');
    expect(boxes().length).toBe(1);
    type('nothing like it');
    expect(boxes().length).toBe(0);
    expect(el().textContent).toContain('No metric matches the search.');
    type('');
    expect(boxes().length).toBe(5);
  });

  it('treats the search text as text, not as markup or a pattern', () => {
    type('<img src=x onerror=alert(1)>');
    expect(boxes().length).toBe(0);
    expect(el().querySelector('img')).toBeNull();
    type('.*');
    expect(boxes().length).toBe(0);
  });

  it('emits a toggle with the key and the new state when a box is changed', () => {
    const b = box('cpu.total_pct');
    b.click();
    expect(toggles).toEqual([{ key: 'cpu.total_pct', checked: true }]);
  });

  it('checks the boxes of the selected keys and announces the count', () => {
    ref.setInput('selected', ['cpu.total_pct', 'fs.free_pct']);
    fixture.detectChanges();
    expect(box('cpu.total_pct').checked).toBe(true);
    expect(box('net.rx_kib_s').checked).toBe(false);
    expect(el().querySelector('[role="status"]')?.textContent).toContain('2 of 3 selected');
  });

  it('disables the unchecked boxes at the limit and keeps the checked ones usable', () => {
    ref.setInput('selected', ['cpu.total_pct', 'fs.free_pct', 'net.rx_kib_s']);
    fixture.detectChanges();
    expect(box('net.tx_kib_s').disabled).toBe(true);
    expect(box('cpu.total_pct').disabled).toBe(false);
    expect(el().textContent).toContain('At most 3 series');
  });

  it('clears the selection with its button, enabled only when something is selected', () => {
    const clear = Array.from(el().querySelectorAll('button')).find((b) => b.textContent?.includes('Clear')) as HTMLButtonElement;
    expect(clear.disabled).toBe(true);
    ref.setInput('selected', ['cpu.total_pct']);
    fixture.detectChanges();
    expect(clear.disabled).toBe(false);
    clear.click();
    expect(cleared).toBe(1);
  });

  it('says to load a range when there are no keys yet, and disables the search', () => {
    ref.setInput('keys', []);
    fixture.detectChanges();
    expect(el().textContent).toContain('Load a range');
    expect((el().querySelector('input[type="search"]') as HTMLInputElement).disabled).toBe(true);
  });

  it('disables every box while the history loads', () => {
    ref.setInput('disabled', true);
    fixture.detectChanges();
    expect(Array.from(el().querySelectorAll('fieldset')).every((f) => f.disabled)).toBe(true);
    expect((el().querySelector('input[type="search"]') as HTMLInputElement).disabled).toBe(true);
  });

  describe('accessibility (WCAG 2.1 AA, structural)', () => {
    it('labels the search box, names the section and groups boxes in fieldsets with legends', () => {
      const input = el().querySelector('input[type="search"]') as HTMLInputElement;
      expect(el().querySelector(`label[for="${input.id}"]`)?.textContent).toContain('Search metrics');
      const section = el().querySelector('section') as HTMLElement;
      expect(el().querySelector(`#${section.getAttribute('aria-labelledby')}`)?.textContent).toContain('Metrics');
      for (const fieldset of Array.from(el().querySelectorAll('fieldset'))) {
        expect(fieldset.querySelector('legend')).not.toBeNull();
      }
    });

    it('gives every checkbox an accessible name from its label and keeps it in the tab order', () => {
      for (const b of boxes()) {
        expect(b.closest('label')?.textContent?.trim().length).toBeGreaterThan(0);
        expect(b.tabIndex).toBeGreaterThanOrEqual(0);
        expect(b.getAttribute('tabindex')).toBeNull();
      }
    });

    it('announces the selection count politely', () => {
      const status = el().querySelector('[role="status"][aria-live="polite"]');
      expect(status).not.toBeNull();
    });
  });
});
