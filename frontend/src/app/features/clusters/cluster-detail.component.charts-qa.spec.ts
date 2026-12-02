import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { of } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { ClusterDetailComponent } from './cluster-detail.component';
import { ClusterService } from '../../core/api/cluster.service';
import { McpApiService } from '../../core/api/mcp-api.service';
import { ServerService } from '../../core/api/server.service';

/**
 * VEZHA-208 S13a QA: the RENDERED chart checkboxes of the cluster form. The S13a refactor changed
 * the template (`chartGroups` became `chartGroups()`), and no spec looked at the DOM: a plant that
 * emptied the list survived every spec. The ids and titles below are the OLD tree's `CHART_GROUPS`
 * (mechanically dumped), in the order users saw them.
 */
const OLD_CHARTS: [string, string][] = [
  ['cpu', 'CPU Usage (%)'],
  ['cpu_cores', 'CPU per Core (%)'],
  ['cpu_iowait', 'CPU I/O Wait (%)'],
  ['mem', 'Memory (MiB)'],
  ['mem_pct', 'Memory Free (%)'],
  ['net', 'Network I/O (KiB/s)'],
  ['disk_throughput', 'Disk Throughput (KiB/s)'],
  ['disk_iops', 'Disk IOPS'],
  ['fs', 'Filesystem (MiB)'],
  ['fs_pct', 'Filesystem Free (%)'],
  ['fs_mounts', 'Filesystem per Mount (MiB)'],
  ['net_ifaces', 'Network per Interface (KiB/s)'],
  ['ssl', 'SSL Certificates (days until expiry)'],
  ['license', 'License (days until expiry)'],
];

const cluster = {
  id: 'cluster-1',
  ownerId: 'owner-1',
  name: 'Production',
  offlineThresholdSeconds: 120,
  createdAt: '2024-01-01T00:00:00Z',
  selectedCharts: null,
  enabledCollectors: null,
};

describe('ClusterDetailComponent chart checkboxes (VEZHA-208 S13a QA)', { timeout: 60_000 }, () => {
  it('renders one checkbox per chart in the old order with the old titles, the default four ticked', async () => {
    await TestBed.configureTestingModule({
      imports: [ClusterDetailComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        {
          provide: ClusterService,
          useValue: {
            getById: vi.fn().mockReturnValue(of(cluster)),
            getMembers: vi.fn().mockReturnValue(of([])),
            getInvitations: vi.fn().mockReturnValue(of([])),
            getMyRole: vi.fn().mockReturnValue(of({ role: 'Owner', isPlatformAdmin: false })),
          },
        },
        {
          provide: McpApiService,
          useValue: { listTokens: vi.fn().mockReturnValue(of({ tokens: [], activeCount: 0, limit: 20 })) },
        },
        { provide: ServerService, useValue: { getByCluster: vi.fn().mockReturnValue(of([])) } },
        { provide: NzMessageService, useValue: { success: vi.fn(), error: vi.fn() } },
        { provide: NzModalService, useValue: { confirm: vi.fn() } },
      ],
    }).compileComponents();
    const fixture = TestBed.createComponent(ClusterDetailComponent);
    fixture.componentRef.setInput('id', 'cluster-1');
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const labels = Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll<HTMLElement>('.charts-grid label'),
    );
    expect(labels.map((l) => (l.textContent ?? '').trim())).toEqual(OLD_CHARTS.map(([, title]) => title));
    const ticked = labels
      .filter((l) => l.classList.contains('ant-checkbox-wrapper-checked'))
      .map((l) => (l.textContent ?? '').trim());
    expect(ticked).toEqual(['CPU Usage (%)', 'Memory (MiB)', 'Network I/O (KiB/s)', 'Disk Throughput (KiB/s)']);
  });
});
