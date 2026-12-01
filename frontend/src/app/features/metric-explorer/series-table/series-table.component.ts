import { Component, input, output } from '@angular/core';
import { TranslateModule } from '@ngx-translate/core';
import { SeriesStats, formatValue } from '../explorer-series';

/** One selected series as the legend table shows it. */
export interface SeriesRow {
  key: string;
  label: string;
  unitSymbol: string;
  color: string;
  /** Drawn on the chart (the legend toggle is on). */
  visible: boolean;
  /** The loaded window has data for this key. */
  hasData: boolean;
  stats: SeriesStats | null;
}

/**
 * VEZHA-208 S13a: the legend of the metric explorer. It is a table, so it doubles as the text
 * alternative of the chart (the same numbers a screen reader cannot get from a canvas), and its
 * rows hold the legend toggle and the remove button as real buttons: reachable with Tab,
 * operated with Enter or Space, their state in `aria-pressed`.
 */
@Component({
  selector: 'app-series-table',
  standalone: true,
  imports: [TranslateModule],
  templateUrl: './series-table.component.html',
  styleUrl: './series-table.component.scss',
})
export class SeriesTableComponent {
  readonly rows = input.required<SeriesRow[]>();
  readonly toggled = output<string>();
  readonly removed = output<string>();

  protected readonly format = formatValue;
}
