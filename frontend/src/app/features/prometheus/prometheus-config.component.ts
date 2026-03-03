import { Component, inject, signal, computed, OnInit } from '@angular/core';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzTableModule } from 'ng-zorro-antd/table';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzTooltipModule } from 'ng-zorro-antd/tooltip';
import { NzMessageService } from 'ng-zorro-antd/message';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components';
import { PrometheusService } from '../../core/api/prometheus.service';
import { AuthService } from '../../core/auth/auth.service';

interface ParsedMetric {
  name: string;
  labels: string;
  value: string;
  help: string;
  type: string;
}

@Component({
  selector: 'app-prometheus-config',
  standalone: true,
  imports: [
    NzCardModule,
    NzButtonModule,
    NzIconModule,
    NzTableModule,
    NzTagModule,
    NzTooltipModule,
    LoadingSpinnerComponent,
  ],
  templateUrl: './prometheus-config.component.html',
  styleUrl: './prometheus-config.component.scss',
})
export class PrometheusConfigComponent implements OnInit {
  private readonly prometheusService = inject(PrometheusService);
  private readonly authService = inject(AuthService);
  private readonly message = inject(NzMessageService);

  readonly metricsLoading = signal(false);
  readonly metricsError = signal('');
  readonly metricsText = signal('');
  readonly metrics = computed(() => this.parseMetrics(this.metricsText()));

  readonly scrapeUrl = computed(() => {
    const user = this.authService.currentUser();
    return user
      ? `/api/prometheus/user/${user.id}?minutes=5`
      : '/api/prometheus/user/...?minutes=5';
  });

  ngOnInit(): void {
    this.testScrape();
  }

  testScrape(): void {
    const user = this.authService.currentUser();
    if (!user) {
      this.metricsError.set('Not authenticated');
      return;
    }

    this.metricsLoading.set(true);
    this.metricsError.set('');
    this.metricsText.set('');

    this.prometheusService.getMetrics(user.id).subscribe({
      next: (text) => {
        this.metricsText.set(text);
        this.metricsLoading.set(false);
      },
      error: (err: unknown) => {
        this.metricsLoading.set(false);
        if (err instanceof HttpErrorResponse) {
          this.metricsError.set(
            `Failed to fetch metrics: ${err.status} ${err.statusText}`,
          );
        } else {
          this.metricsError.set('Failed to fetch metrics.');
        }
      },
    });
  }

  copyUrl(): void {
    navigator.clipboard.writeText(window.location.origin + this.scrapeUrl());
    this.message.success('URL copied to clipboard');
  }

  private parseMetrics(text: string): ParsedMetric[] {
    if (!text) return [];

    const lines = text.split('\n');
    const result: ParsedMetric[] = [];
    const helpMap = new Map<string, string>();
    const typeMap = new Map<string, string>();

    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;

      if (trimmed.startsWith('# HELP ')) {
        const rest = trimmed.substring(7);
        const spaceIdx = rest.indexOf(' ');
        if (spaceIdx > 0) {
          helpMap.set(rest.substring(0, spaceIdx), rest.substring(spaceIdx + 1));
        }
        continue;
      }

      if (trimmed.startsWith('# TYPE ')) {
        const rest = trimmed.substring(7);
        const spaceIdx = rest.indexOf(' ');
        if (spaceIdx > 0) {
          typeMap.set(rest.substring(0, spaceIdx), rest.substring(spaceIdx + 1));
        }
        continue;
      }

      if (trimmed.startsWith('#')) continue;

      // Parse metric line: name{labels} value or name value
      const braceOpen = trimmed.indexOf('{');
      let name: string;
      let labels = '';
      let valueStr: string;

      if (braceOpen > 0) {
        name = trimmed.substring(0, braceOpen);
        const braceClose = trimmed.indexOf('}', braceOpen);
        if (braceClose > 0) {
          labels = trimmed.substring(braceOpen + 1, braceClose);
          valueStr = trimmed.substring(braceClose + 1).trim();
        } else {
          continue;
        }
      } else {
        const parts = trimmed.split(/\s+/);
        if (parts.length < 2) continue;
        name = parts[0];
        valueStr = parts[1];
      }

      result.push({
        name,
        labels,
        value: valueStr,
        help: helpMap.get(name) ?? '',
        type: typeMap.get(name) ?? '',
      });
    }

    return result;
  }
}
