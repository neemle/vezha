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
import { Cluster } from '../../core/models/cluster.model';

/**
 * VEZHA-208 S13a: the chart ids the cluster form sends are the ids the SERVER validates (BR-012,
 * `VALID_CHART_IDS` in rust-backend `http/support.rs`), whatever the metric catalog does. The
 * list below is a literal copy of that server list; a catalog change that makes the form send an
 * id the server refuses (a 400 "Invalid chart ids") fails here.
 */
const SERVER_VALID_CHART_IDS = [
  'cpu',
  'cpu_cores',
  'cpu_iowait',
  'mem',
  'mem_pct',
  'net',
  'net_ifaces',
  'disk_throughput',
  'disk_iops',
  'fs',
  'fs_pct',
  'fs_mounts',
  'ssl',
  'license',
];

const cluster: Cluster = {
  id: 'cluster-1',
  ownerId: 'owner-1',
  name: 'Production',
  offlineThresholdSeconds: 120,
  createdAt: '2024-01-01T00:00:00Z',
  selectedCharts: null,
  enabledCollectors: null,
};

describe('ClusterDetailComponent chart ids (VEZHA-208 S13a, BR-012)', { timeout: 60_000 }, () => {
  let component: ClusterDetailComponent;
  let update: ReturnType<typeof vi.fn>;

  beforeEach(async () => {
    update = vi.fn().mockReturnValue(of(cluster));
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
            update,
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
    component = fixture.componentInstance;
    component.ngOnInit();
  });

  it('offers exactly the ids of the server list, with the titles users see', () => {
    const offered = component.chartGroups();
    expect(offered.map((g) => g.id).sort()).toEqual([...SERVER_VALID_CHART_IDS].sort());
    expect(offered.find((g) => g.id === 'disk_throughput')?.title).toBe('Disk Throughput (KiB/s)');
    expect(offered.find((g) => g.id === 'ssl')?.title).toBe('SSL Certificates (days until expiry)');
  });

  it('sends the default selection when nothing was changed', () => {
    component.saveChartSelection();
    expect(update).toHaveBeenCalledWith('cluster-1', {
      selectedCharts: ['cpu', 'mem', 'net', 'disk_throughput'],
    });
  });

  it('sends only ids the server accepts, whatever the user ticks', () => {
    for (const group of component.chartGroups()) component.toggleChart(group.id, true);
    component.saveChartSelection();
    const sent = update.mock.calls[0][1].selectedCharts as string[];
    expect(sent.length).toBe(SERVER_VALID_CHART_IDS.length);
    for (const id of sent) expect(SERVER_VALID_CHART_IDS).toContain(id);
  });

  it('sends the ids of a custom selection and nothing else', () => {
    component.toggleChart('cpu', false);
    component.toggleChart('ssl', true);
    component.saveChartSelection();
    expect(update.mock.calls[0][1].selectedCharts.sort()).toEqual(
      ['disk_throughput', 'mem', 'net', 'ssl'].sort(),
    );
  });
});
