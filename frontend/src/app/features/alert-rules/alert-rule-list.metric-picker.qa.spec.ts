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

/**
 * VEZHA-208 S13a QA: the dimension filter hint of the alert rule form for 53 keys, mechanically
 * taken from the OLD tree (main + ci-frontend) by running the same dump on both trees (the 26 KB
 * dumps of the picker, the favourites, the chart groups and these hints were byte-identical). The
 * author's characterization pinned 9 keys; this pins the prefix edges (case, trailing dot,
 * whitespace, a process key with a command line, an unlisted family) a catalog refactor can move.
 */
const OLD_HINTS: [string, string][] = [
  ["cpu.total_pct", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["cpu.core_pct", "e.g. {\"core\":\"0\"}"],
  ["cpu.iowait_pct", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["cpu.core_iowait_pct", "e.g. {\"core\":\"0\"}"],
  ["cpu.core", "e.g. {\"core\":\"0\"}"],
  ["cpu.coreX", "e.g. {\"core\":\"0\"}"],
  ["cpu.", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["cpu", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["CPU.core_pct", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["mem.ram_used_mib", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["mem.ram_total_mib", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["mem.free_mib", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["mem.free_pct", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["net.rx_kib_s", "e.g. {\"iface\":\"eth0\"}"],
  ["net.tx_kib_s", "e.g. {\"iface\":\"eth0\"}"],
  ["net.", "e.g. {\"iface\":\"eth0\"}"],
  ["net", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["net_x", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["disk.read_iops", "e.g. {\"device\":\"sda\"}"],
  ["disk.write_iops", "e.g. {\"device\":\"sda\"}"],
  ["disk.read_kib_s", "e.g. {\"device\":\"sda\"}"],
  ["disk.write_kib_s", "e.g. {\"device\":\"sda\"}"],
  ["disk.", "e.g. {\"device\":\"sda\"}"],
  ["fs.total_mib", "e.g. {\"mount\":\"/\"}"],
  ["fs.free_mib", "e.g. {\"mount\":\"/\"}"],
  ["fs.free_pct", "e.g. {\"mount\":\"/\"}"],
  ["fs.", "e.g. {\"mount\":\"/\"}"],
  ["fs", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["ssl.days_until_expiry", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["ssl.x", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["web.requests_per_min", "e.g. {\"vhost\":\"example.com\"}"],
  ["web.requests_per_sec", "e.g. {\"vhost\":\"example.com\"}"],
  ["web.error_rate_pct", "e.g. {\"vhost\":\"example.com\"}"],
  ["web.2xx_per_min", "e.g. {\"vhost\":\"example.com\"}"],
  ["web.3xx_per_min", "e.g. {\"vhost\":\"example.com\"}"],
  ["web.4xx_per_min", "e.g. {\"vhost\":\"example.com\"}"],
  ["web.5xx_per_min", "e.g. {\"vhost\":\"example.com\"}"],
  ["web.", "e.g. {\"vhost\":\"example.com\"}"],
  ["web.zzz", "e.g. {\"vhost\":\"example.com\"}"],
  ["license.days_until_expiry", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["proc.cpu_pct", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["proc.rss_mib", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["proc.iowait_ticks", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["proc.read_kib_s", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["proc.write_kib_s", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["proc.cpu_pct::nginx", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["proc.cpu_pct::fs.x", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["x.fs.free", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  [" fs.x", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["mysql.threads", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["FS.free_mib", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["Net.rx", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["", "e.g. {\"exe\":\"/usr/sbin/mysqld\"}"],
  ["cpu.core_pct::mysqld", "e.g. {\"core\":\"0\"}"],
  ["web.2xx_per_min::a", "e.g. {\"vhost\":\"example.com\"}"],
];

describe('AlertRuleListComponent dimension filter hints, old tree vs catalog (VEZHA-208 S13a QA)', () => {
  let component: AlertRuleListComponent;
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [AlertRuleListComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(), provideAnimationsAsync(), provideHttpClient(), provideRouter([]),
        { provide: AlertRuleService, useValue: { getMyRules: vi.fn().mockReturnValue(of([])) } },
        { provide: AlertRuleGroupService, useValue: { getByCluster: vi.fn().mockReturnValue(of([])) } },
        { provide: ClusterService, useValue: {
            getAll: vi.fn().mockReturnValue(of([])),
            getMyRole: vi.fn().mockReturnValue(of({ role: 'Manager', isPlatformAdmin: false })),
            getMembers: vi.fn().mockReturnValue(of([])) } },
        { provide: ProcessFavoriteService, useValue: { getByCluster: vi.fn().mockReturnValue(of([])) } },
        { provide: NotificationService, useValue: { getChannels: vi.fn().mockReturnValue(of([])) } },
        { provide: AuthService, useValue: { currentUser: vi.fn().mockReturnValue({ id: 'u', email: 'a@b.c', name: 'M', isPlatformAdmin: false }) } },
        { provide: NzMessageService, useValue: { success: vi.fn(), error: vi.fn(), warning: vi.fn() } },
        { provide: NzModalService, useValue: { confirm: vi.fn() } },
      ],
    }).compileComponents();
    component = TestBed.createComponent(AlertRuleListComponent).componentInstance;
  });

  it.each(OLD_HINTS)('hints %j as the old prefix rules did', (key, hint) => {
    expect(component.getDimensionFilterHint(key)).toBe(hint);
  });

  it('shows a favourite process name as plain text in its group label and keeps the command line in the key', () => {
    component.favorites.set([
      { id: 'f', userId: 'u', clusterId: 'c', cmdlinePattern: '/x/"y"', displayName: '<img src=x onerror=alert(1)>', createdAt: '2024-01-01T00:00:00Z' },
    ]);
    const group = component.metricGroups().find((g) => g.label.endsWith('(process)'));
    expect(group?.label).toBe('<img src=x onerror=alert(1)> (process)');
    expect(group?.metrics[0].key).toBe('proc.cpu_pct::/x/"y"');
  });
});
