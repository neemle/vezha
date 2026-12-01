import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { of } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { TranslateModule } from '@ngx-translate/core';
import { AlertRuleListComponent } from './alert-rule-list.component';
import { AlertRuleService } from '../../core/api/alert-rule.service';
import { AlertRuleGroupService } from '../../core/api/alert-rule-group.service';
import { ProcessFavoriteService } from '../../core/api/process-favorite.service';
import { ClusterService } from '../../core/api/cluster.service';
import { NotificationService } from '../../core/api/notification.service';
import { AuthService } from '../../core/auth/auth.service';
import { ProcessFavorite } from '../../core/models/alert-rule.model';

/**
 * VEZHA-208 S13a characterization: the metric picker of the alert rule form, frozen as a literal
 * BEFORE the catalog refactor. The picker's groups, option keys and option labels are what a user
 * reads and what the server receives as `metricKey`; the refactor moves their source to the
 * metric catalog and must not change one character of them.
 */
const HOST_GROUPS = [
  {
    label: 'CPU',
    metrics: [
      { key: 'cpu.total_pct', label: 'Total average (%)' },
      { key: 'cpu.core_pct', label: 'Per-core usage (%)' },
      { key: 'cpu.iowait_pct', label: 'I/O wait (%)' },
      { key: 'cpu.core_iowait_pct', label: 'Per-core I/O wait (%)' },
    ],
  },
  {
    label: 'Memory',
    metrics: [
      { key: 'mem.ram_used_mib', label: 'RAM used (MiB)' },
      { key: 'mem.ram_total_mib', label: 'RAM total (MiB)' },
      { key: 'mem.free_mib', label: 'RAM free (MiB)' },
      { key: 'mem.free_pct', label: 'RAM free (%)' },
    ],
  },
  {
    label: 'Network',
    metrics: [
      { key: 'net.rx_kib_s', label: 'Receive rate (KiB/s) — filter: {"iface":"eth0"}' },
      { key: 'net.tx_kib_s', label: 'Transmit rate (KiB/s) — filter: {"iface":"eth0"}' },
    ],
  },
  {
    label: 'Disk',
    metrics: [
      { key: 'disk.read_iops', label: 'Read IOPS — filter: {"device":"sda"}' },
      { key: 'disk.write_iops', label: 'Write IOPS — filter: {"device":"sda"}' },
      { key: 'disk.read_kib_s', label: 'Read throughput (KiB/s)' },
      { key: 'disk.write_kib_s', label: 'Write throughput (KiB/s)' },
    ],
  },
  {
    label: 'Filesystem',
    metrics: [
      { key: 'fs.total_mib', label: 'Total space (MiB) — filter: {"mount":"/"}' },
      { key: 'fs.free_mib', label: 'Free space (MiB) — filter: {"mount":"/"}' },
      { key: 'fs.free_pct', label: 'Free space (%) — filter: {"mount":"/"}' },
    ],
  },
  {
    label: 'SSL',
    metrics: [{ key: 'ssl.days_until_expiry', label: 'Days until expiry (all certs)' }],
  },
  {
    label: 'Web (720+)',
    metrics: [
      { key: 'web.requests_per_min', label: 'Requests per minute' },
      { key: 'web.requests_per_sec', label: 'Requests per second' },
      { key: 'web.error_rate_pct', label: 'Error rate (%)' },
      { key: 'web.2xx_per_min', label: '2xx responses per minute' },
      { key: 'web.3xx_per_min', label: '3xx responses per minute' },
      { key: 'web.4xx_per_min', label: '4xx responses per minute' },
      { key: 'web.5xx_per_min', label: '5xx responses per minute' },
    ],
  },
  {
    label: 'License',
    metrics: [{ key: 'license.days_until_expiry', label: 'Days until expiry' }],
  },
];

const PROCESS_OTHER = {
  label: 'Process — other (720+)',
  metrics: [
    { key: 'proc.cpu_pct', label: 'CPU (%)' },
    { key: 'proc.rss_mib', label: 'RSS (MiB)' },
    { key: 'proc.iowait_ticks', label: 'I/O wait (ticks/s, Linux)' },
    { key: 'proc.read_kib_s', label: 'Disk read (KiB/s)' },
    { key: 'proc.write_kib_s', label: 'Disk write (KiB/s)' },
  ],
};

function favourite(name: string, pattern: string): ProcessFavorite {
  return {
    id: `fav-${name}`,
    userId: 'user-1',
    clusterId: 'cluster-1',
    cmdlinePattern: pattern,
    displayName: name,
    createdAt: '2024-01-01T00:00:00Z',
  };
}

describe('AlertRuleListComponent metric picker (VEZHA-208 S13a characterization)', () => {
  let component: AlertRuleListComponent;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [AlertRuleListComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: AlertRuleService, useValue: { getMyRules: vi.fn().mockReturnValue(of([])) } },
        { provide: AlertRuleGroupService, useValue: { getByCluster: vi.fn().mockReturnValue(of([])) } },
        {
          provide: ClusterService,
          useValue: {
            getAll: vi.fn().mockReturnValue(of([])),
            getMyRole: vi.fn().mockReturnValue(of({ role: 'Manager', isPlatformAdmin: false })),
            getMembers: vi.fn().mockReturnValue(of([])),
          },
        },
        { provide: ProcessFavoriteService, useValue: { getByCluster: vi.fn().mockReturnValue(of([])) } },
        { provide: NotificationService, useValue: { getChannels: vi.fn().mockReturnValue(of([])) } },
        {
          provide: AuthService,
          useValue: {
            currentUser: vi.fn().mockReturnValue({
              id: 'user-1',
              email: 'me@test.com',
              name: 'Me',
              isPlatformAdmin: false,
            }),
          },
        },
        { provide: NzMessageService, useValue: { success: vi.fn(), error: vi.fn(), warning: vi.fn() } },
        { provide: NzModalService, useValue: { confirm: vi.fn() } },
      ],
    }).compileComponents();
    component = TestBed.createComponent(AlertRuleListComponent).componentInstance;
  });

  it('offers the host groups, then the generic process group, with no favourites', () => {
    expect(component.metricGroups()).toEqual([...HOST_GROUPS, PROCESS_OTHER]);
  });

  it('puts a group per favourite process between the host groups and the generic process group', () => {
    component.favorites.set([favourite('MySQL', 'mysqld'), favourite('Nginx', '/usr/sbin/nginx')]);
    expect(component.metricGroups()).toEqual([
      ...HOST_GROUPS,
      {
        label: 'MySQL (process)',
        metrics: [
          { key: 'proc.cpu_pct::mysqld', label: 'MySQL CPU (%)' },
          { key: 'proc.rss_mib::mysqld', label: 'MySQL RSS (MiB)' },
          { key: 'proc.iowait_ticks::mysqld', label: 'MySQL I/O wait (ticks/s, Linux)' },
          { key: 'proc.read_kib_s::mysqld', label: 'MySQL Disk read (KiB/s)' },
          { key: 'proc.write_kib_s::mysqld', label: 'MySQL Disk write (KiB/s)' },
        ],
      },
      {
        label: 'Nginx (process)',
        metrics: [
          { key: 'proc.cpu_pct::/usr/sbin/nginx', label: 'Nginx CPU (%)' },
          { key: 'proc.rss_mib::/usr/sbin/nginx', label: 'Nginx RSS (MiB)' },
          { key: 'proc.iowait_ticks::/usr/sbin/nginx', label: 'Nginx I/O wait (ticks/s, Linux)' },
          { key: 'proc.read_kib_s::/usr/sbin/nginx', label: 'Nginx Disk read (KiB/s)' },
          { key: 'proc.write_kib_s::/usr/sbin/nginx', label: 'Nginx Disk write (KiB/s)' },
        ],
      },
      PROCESS_OTHER,
    ]);
  });

  it('keeps the filter hint of each metric family', () => {
    expect(component.getDimensionFilterHint('fs.free_mib')).toBe('e.g. {"mount":"/"}');
    expect(component.getDimensionFilterHint('net.rx_kib_s')).toBe('e.g. {"iface":"eth0"}');
    expect(component.getDimensionFilterHint('disk.read_iops')).toBe('e.g. {"device":"sda"}');
    expect(component.getDimensionFilterHint('cpu.core_pct')).toBe('e.g. {"core":"0"}');
    expect(component.getDimensionFilterHint('cpu.core_iowait_pct')).toBe('e.g. {"core":"0"}');
    expect(component.getDimensionFilterHint('web.requests_per_min')).toBe(
      'e.g. {"vhost":"example.com"}',
    );
    expect(component.getDimensionFilterHint('proc.cpu_pct')).toBe('e.g. {"exe":"/usr/sbin/mysqld"}');
    expect(component.getDimensionFilterHint('cpu.total_pct')).toBe(
      'e.g. {"exe":"/usr/sbin/mysqld"}',
    );
    expect(component.getDimensionFilterHint('')).toBe('e.g. {"exe":"/usr/sbin/mysqld"}');
  });

  it('tells process and SSL metrics by their key prefix', () => {
    expect(component.isProcessMetric('proc.cpu_pct')).toBe(true);
    expect(component.isProcessMetric('cpu.total_pct')).toBe(false);
    expect(component.isSslMetric('ssl.days_until_expiry')).toBe(true);
    expect(component.isSslMetric('fs.free_pct')).toBe(false);
  });
});
