import { Component, computed, inject, input, output, signal } from '@angular/core';
import { TranslateModule } from '@ngx-translate/core';
import { MetricCatalog } from '../../../core/services/metric-catalog.service';

export interface MetricToggle {
  key: string;
  checked: boolean;
}

/**
 * VEZHA-208 S13a: the metric list of the explorer: a search box and the keys the server has,
 * grouped as the catalog groups them, each a native checkbox. Native controls keep the
 * keyboard (Tab, Space), the screen-reader names and the dark mode of the page for free.
 */
@Component({
  selector: 'app-metric-picker',
  standalone: true,
  imports: [TranslateModule],
  templateUrl: './metric-picker.component.html',
  styleUrl: './metric-picker.component.scss',
})
export class MetricPickerComponent {
  private readonly catalog = inject(MetricCatalog);

  /** The keys the loaded window holds. */
  readonly keys = input.required<string[]>();
  readonly selected = input.required<string[]>();
  readonly max = input.required<number>();
  /** The history is loading or was not loaded: no key can be chosen. */
  readonly disabled = input(false);

  readonly toggled = output<MetricToggle>();
  readonly cleared = output<void>();

  protected readonly query = signal('');

  protected readonly selectedSet = computed(() => new Set(this.selected()));
  protected readonly atMax = computed(() => this.selected().length >= this.max());
  protected readonly matches = computed(() => this.catalog.searchKeys(this.keys(), this.query()));
  protected readonly groups = computed(() => this.catalog.groupKeys(this.matches()));

  protected onQuery(event: Event): void {
    this.query.set((event.target as HTMLInputElement).value);
  }

  protected onChange(key: string, event: Event): void {
    this.toggled.emit({ key, checked: (event.target as HTMLInputElement).checked });
  }
}
