import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ComponentRef, provideZonelessChangeDetection, signal } from '@angular/core';
import { ThemeService } from '../../../core/services/theme.service';
import { ChartSeriesInput } from '../chart-config';
import { ExplorerDataset } from '../explorer-series';
import { ExplorerChartComponent } from './explorer-chart.component';

/** Chart.js needs a real canvas; jsdom has none, so the chart is a recorder. */
const made = vi.hoisted(() => ({ charts: [] as { canvas: unknown; config: unknown; destroyed: boolean }[] }));

vi.mock('chart.js', () => {
  class FakeChart {
    static register(): void {}
    destroyed = false;
    constructor(
      readonly canvas: unknown,
      readonly config: unknown,
    ) {
      made.charts.push(this);
    }
    destroy(): void {
      this.destroyed = true;
    }
  }
  return { Chart: FakeChart, Filler: {}, registerables: [] };
});

const dataset: ExplorerDataset = {
  times: [1, 2],
  keys: ['a.pct', 'b.mib'],
  columns: new Map([
    ['a.pct', { avg: [1, 2], min: [0, 1], max: [2, 3] }],
    ['b.mib', { avg: [5, 6], min: [4, 5], max: [6, 7] }],
  ]),
};

const a: ChartSeriesInput = { key: 'a.pct', unit: 'percent', unitSymbol: '%', color: '#111111', chart: 'line' };
const b: ChartSeriesInput = { key: 'b.mib', unit: 'mib', unitSymbol: 'MiB', color: '#222222', chart: 'line' };

describe('ExplorerChartComponent', () => {
  let fixture: ComponentFixture<ExplorerChartComponent>;
  let ref: ComponentRef<ExplorerChartComponent>;
  const theme = signal<'light' | 'dark'>('light');

  beforeEach(async () => {
    made.charts.length = 0;
    theme.set('light');
    await TestBed.configureTestingModule({
      imports: [ExplorerChartComponent],
      providers: [
        provideZonelessChangeDetection(),
        { provide: ThemeService, useValue: { resolved: theme } },
      ],
    }).compileComponents();
    fixture = TestBed.createComponent(ExplorerChartComponent);
    ref = fixture.componentRef;
    ref.setInput('dataset', dataset);
    ref.setInput('series', [a]);
    ref.setInput('label', 'Line chart of 1 series');
    fixture.detectChanges();
  });

  const config = (i = made.charts.length - 1) => made.charts[i].config as { data: { datasets: { label: string }[] } };

  it('draws a chart on its canvas from the dataset and the series', () => {
    expect(made.charts.length).toBe(1);
    expect(made.charts[0].canvas).toBe(fixture.nativeElement.querySelector('canvas'));
    expect(config().data.datasets.map((d) => d.label)).toEqual(['a.pct']);
  });

  it('rebuilds the chart and destroys the old one when the series change', () => {
    ref.setInput('series', [a, b]);
    fixture.detectChanges();
    expect(made.charts.length).toBe(2);
    expect(made.charts[0].destroyed).toBe(true);
    expect(config().data.datasets.map((d) => d.label)).toEqual(['a.pct', 'b.mib']);
  });

  it('adds the band datasets when the band is switched on', () => {
    ref.setInput('showBand', true);
    fixture.detectChanges();
    expect(config().data.datasets.map((d) => d.label)).toEqual(['a.pct max', 'a.pct min', 'a.pct']);
  });

  it('rebuilds when the theme changes, so the grid and tick colours follow the theme', () => {
    const before = made.charts.length;
    theme.set('dark');
    fixture.detectChanges();
    expect(made.charts.length).toBe(before + 1);
    expect(made.charts[before - 1].destroyed).toBe(true);
  });

  it('rebuilds when the data changes', () => {
    const before = made.charts.length;
    ref.setInput('dataset', { ...dataset });
    fixture.detectChanges();
    expect(made.charts.length).toBe(before + 1);
  });

  it('gives the canvas the text label as an image role', () => {
    const canvas = fixture.nativeElement.querySelector('canvas') as HTMLCanvasElement;
    expect(canvas.getAttribute('role')).toBe('img');
    expect(canvas.getAttribute('aria-label')).toBe('Line chart of 1 series');
  });

  it('destroys the chart with the component', () => {
    fixture.destroy();
    expect(made.charts[made.charts.length - 1].destroyed).toBe(true);
  });
});
