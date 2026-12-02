import {
  Component,
  ElementRef,
  OnDestroy,
  effect,
  inject,
  input,
  untracked,
  viewChild,
} from '@angular/core';
import { Chart, Filler, registerables } from 'chart.js';
import { ThemeService } from '../../../core/services/theme.service';
import { ChartSeriesInput, buildChartConfig } from '../chart-config';
import { ExplorerDataset } from '../explorer-series';

Chart.register(...registerables, Filler);

/**
 * VEZHA-208 S13a: the chart of the metric explorer. It draws what it is given (a dataset and the
 * visible series) and owns nothing else; the canvas is a picture, so the page that hosts it
 * gives the chart a text label and a table of the same numbers.
 */
@Component({
  selector: 'app-explorer-chart',
  standalone: true,
  templateUrl: './explorer-chart.component.html',
  styleUrl: './explorer-chart.component.scss',
})
export class ExplorerChartComponent implements OnDestroy {
  private readonly themeService = inject(ThemeService);

  readonly dataset = input.required<ExplorerDataset>();
  readonly series = input.required<ChartSeriesInput[]>();
  readonly showBand = input(false);
  /** The text alternative of the picture. */
  readonly label = input('');

  private readonly canvas = viewChild.required<ElementRef<HTMLCanvasElement>>('canvas');
  private chart: Chart | null = null;

  constructor() {
    effect(() => {
      const canvas = this.canvas().nativeElement;
      const dataset = this.dataset();
      const series = this.series();
      const band = this.showBand();
      this.themeService.resolved();
      untracked(() => this.draw(canvas, dataset, series, band));
    });
  }

  ngOnDestroy(): void {
    this.chart?.destroy();
    this.chart = null;
  }

  private draw(
    canvas: HTMLCanvasElement,
    dataset: ExplorerDataset,
    series: ChartSeriesInput[],
    band: boolean,
  ): void {
    // a data or series change rebuilds the chart: its axes depend on the units of the series
    this.chart?.destroy();
    const config = buildChartConfig(dataset, series, band, {
      grid: this.cssVar('--vzh-chart-grid'),
      tick: this.cssVar('--vzh-chart-tick'),
    });
    this.chart = new Chart(canvas, config);
  }

  private cssVar(name: string): string {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  }
}
