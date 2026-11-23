import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { NEVER, of, throwError } from 'rxjs';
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
import { AlertRule } from '../../core/models/alert-rule.model';
import { Cluster } from '../../core/models/cluster.model';

describe('AlertRuleListComponent', () => {
  let component: AlertRuleListComponent;
  let fixture: ComponentFixture<AlertRuleListComponent>;
  let alertRuleServiceSpy: Record<string, ReturnType<typeof vi.fn>>;
  let groupServiceSpy: Record<string, ReturnType<typeof vi.fn>>;
  let clusterServiceSpy: Record<string, ReturnType<typeof vi.fn>>;
  let favServiceSpy: Record<string, ReturnType<typeof vi.fn>>;
  let notificationServiceSpy: Record<string, ReturnType<typeof vi.fn>>;
  let authServiceSpy: { currentUser: ReturnType<typeof vi.fn> };
  let messageSpy: Record<string, ReturnType<typeof vi.fn>>;
  let modalSpy: Record<string, ReturnType<typeof vi.fn>>;

  const mockRules: AlertRule[] = [
    {
      id: 'rule-1',
      userId: 'user-1',
      clusterId: 'cluster-1',
      metricKey: 'cpu.total_pct',
      dimensionFilterJson: null,
      comparator: 'Above',
      warnEnabled: true,
      warnThreshold: 80,
      critEnabled: true,
      critThreshold: 95,
      cooldownSeconds: 300,
      channelsJson: null,
      createdAt: '2024-01-01T00:00:00Z',
      groupId: null,
    },
  ];

  const mockClusters: Cluster[] = [
    {
      id: 'cluster-1',
      ownerId: 'owner-1',
      name: 'Production',
      offlineThresholdSeconds: 120,
      createdAt: '2024-01-01T00:00:00Z',
      selectedCharts: null,
      enabledCollectors: null,
    },
  ];

  beforeEach(async () => {
    alertRuleServiceSpy = {
      getMyRules: vi.fn(),
      create: vi.fn(),
      update: vi.fn(),
      delete: vi.fn(),
    };
    groupServiceSpy = {
      getByCluster: vi.fn().mockReturnValue(of([])),
      create: vi.fn(),
      update: vi.fn(),
      delete: vi.fn(),
    };
    clusterServiceSpy = {
      getAll: vi.fn(),
      getMyRole: vi.fn().mockReturnValue(of({ role: 'Manager', isPlatformAdmin: false })),
      getMembers: vi.fn().mockReturnValue(of([])),
    };
    favServiceSpy = { getByCluster: vi.fn().mockReturnValue(of([])), create: vi.fn(), delete: vi.fn() };
    notificationServiceSpy = { getChannels: vi.fn().mockReturnValue(of([])) };
    authServiceSpy = {
      currentUser: vi.fn().mockReturnValue({ id: 'user-1', email: 'me@test.com', name: 'Me', isPlatformAdmin: false }),
    };
    messageSpy = { success: vi.fn(), error: vi.fn(), warning: vi.fn() };
    modalSpy = { confirm: vi.fn() };

    alertRuleServiceSpy['getMyRules'].mockReturnValue(of(mockRules));
    alertRuleServiceSpy['getByCluster'] = vi.fn().mockReturnValue(of([]));
    clusterServiceSpy['getAll'].mockReturnValue(of(mockClusters));

    await TestBed.configureTestingModule({
      imports: [AlertRuleListComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: AlertRuleService, useValue: alertRuleServiceSpy },
        { provide: AlertRuleGroupService, useValue: groupServiceSpy },
        { provide: ClusterService, useValue: clusterServiceSpy },
        { provide: ProcessFavoriteService, useValue: favServiceSpy },
        { provide: NotificationService, useValue: notificationServiceSpy },
        { provide: AuthService, useValue: authServiceSpy },
        { provide: NzMessageService, useValue: messageSpy },
        { provide: NzModalService, useValue: modalSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(AlertRuleListComponent);
    component = fixture.componentInstance;
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should load rules and clusters on init', () => {
    component.ngOnInit();
    expect(alertRuleServiceSpy['getMyRules']).toHaveBeenCalled();
    expect(clusterServiceSpy['getAll']).toHaveBeenCalled();
    expect(component.rules()).toEqual(mockRules);
    expect(component.clusters()).toEqual(mockClusters);
  });

  it('should handle rules loading error with HttpErrorResponse', () => {
    const httpError = new HttpErrorResponse({ status: 500, statusText: 'Error' });
    alertRuleServiceSpy['getMyRules'].mockReturnValue(throwError(() => httpError));
    component.ngOnInit();
    expect(component.errorMessage()).toBe('Failed to load rules: Error');
  });

  it('should not create rule when required fields are empty', () => {
    component.formState = component['getEmptyForm']();
    component.onCreate();
    expect(alertRuleServiceSpy['create']).not.toHaveBeenCalled();
  });

  describe('the checks the API makes (VEZHA-107)', () => {
    const validForm = () => ({
      clusterId: 'cluster-1',
      metricKey: 'cpu.total_pct',
      dimensionFilterJson: '',
      comparator: 'Above',
      warnEnabled: true,
      warnThreshold: 80 as number | null,
      critEnabled: false,
      critThreshold: null as number | null,
      cooldownSeconds: 300 as number | null,
      groupId: '',
      targetUserId: '',
      channelIds: [] as string[],
    });

    it('does not send a rule whose enabled level has no threshold, and says why', () => {
      const cases: Array<[string, Partial<ReturnType<typeof validForm>>, string]> = [
        ['warning', { warnThreshold: null }, 'warning threshold'],
        ['critical', { critEnabled: true, critThreshold: null }, 'critical threshold'],
      ];
      for (const [label, edit, text] of cases) {
        messageSpy['error'].mockClear();
        component.formState = { ...validForm(), ...edit };
        component.onCreate();
        expect(alertRuleServiceSpy['create'], label).not.toHaveBeenCalled();
        expect(messageSpy['error'], label).toHaveBeenCalledWith(expect.stringContaining(text));
        expect(component.submitting(), label).toBe(false);
      }
    });

    it('sends a zero threshold: zero is a threshold', () => {
      alertRuleServiceSpy['create'].mockReturnValue(of(mockRules[0]));
      component.formState = { ...validForm(), warnThreshold: 0, critEnabled: true, critThreshold: 0 };
      component.onCreate();
      expect(alertRuleServiceSpy['create']).toHaveBeenCalledWith(
        'cluster-1',
        expect.objectContaining({ warnThreshold: 0, critThreshold: 0 }),
      );
    });

    it('does not send a level that is off without a threshold', () => {
      alertRuleServiceSpy['create'].mockReturnValue(of(mockRules[0]));
      component.formState = { ...validForm(), warnEnabled: false, warnThreshold: null };
      component.onCreate();
      expect(alertRuleServiceSpy['create']).toHaveBeenCalled();
      expect(messageSpy['error']).not.toHaveBeenCalled();
    });

    it('does not send a cooldown outside 1 to 86400 seconds or a fractional one', () => {
      for (const cooldown of [0, -1, 86401, 60.5]) {
        messageSpy['error'].mockClear();
        component.formState = { ...validForm(), cooldownSeconds: cooldown };
        component.onCreate();
        expect(alertRuleServiceSpy['create'], String(cooldown)).not.toHaveBeenCalled();
        expect(messageSpy['error'], String(cooldown)).toHaveBeenCalledWith(
          expect.stringContaining('between 1 and 86400'),
        );
      }
    });

    it('sends the bounds of the cooldown and leaves an empty cooldown to the API', () => {
      alertRuleServiceSpy['create'].mockReturnValue(of(mockRules[0]));
      for (const cooldown of [1, 86400, null]) {
        component.formState = { ...validForm(), cooldownSeconds: cooldown };
        component.onCreate();
      }
      expect(alertRuleServiceSpy['create']).toHaveBeenCalledTimes(3);
      expect(messageSpy['error']).not.toHaveBeenCalled();
    });

    it('checks an edit the same way and sends nothing', () => {
      component.onEdit(mockRules[0]);
      component.formState = { ...component.formState, critEnabled: true, critThreshold: null };
      component.onUpdate();
      expect(alertRuleServiceSpy['update']).not.toHaveBeenCalled();
      expect(messageSpy['error']).toHaveBeenCalledWith(expect.stringContaining('critical threshold'));
      messageSpy['error'].mockClear();
      component.formState = { ...component.formState, critThreshold: 95, cooldownSeconds: 0 };
      component.onUpdate();
      expect(alertRuleServiceSpy['update']).not.toHaveBeenCalled();
      expect(messageSpy['error']).toHaveBeenCalledWith(expect.stringContaining('between 1 and 86400'));
    });
  });

  it('should create rule and reload on success', () => {
    alertRuleServiceSpy['create'].mockReturnValue(of(mockRules[0]));
    component.formState = {
      clusterId: 'cluster-1',
      metricKey: 'cpu.total_pct',
      dimensionFilterJson: '',
      comparator: 'Above',
      warnEnabled: true,
      warnThreshold: 80,
      critEnabled: false,
      critThreshold: null,
      cooldownSeconds: 300,
      groupId: '',
      targetUserId: '',
      channelIds: [],
    };
    component.onCreate();
    expect(alertRuleServiceSpy['create']).toHaveBeenCalled();
    expect(component.submitting()).toBe(false);
    expect(messageSpy['success']).toHaveBeenCalledWith('Alert rule created');
  });

  it('should call modal.confirm on delete', () => {
    component.onDelete(mockRules[0]);
    expect(modalSpy['confirm']).toHaveBeenCalledWith(
      expect.objectContaining({ nzTitle: 'Delete Alert Rule', nzOkDanger: true }),
    );
  });

  it('should have empty form with default cooldown of 300', () => {
    const emptyForm = component['getEmptyForm']();
    expect(emptyForm.cooldownSeconds).toBe(300);
  });

  it('should include process metrics in metricGroups', () => {
    const allKeys = component.metricGroups().flatMap(g => g.metrics.map(m => m.key));
    expect(allKeys).toContain('cpu.iowait_pct');
    expect(allKeys).toContain('proc.cpu_pct');
    expect(allKeys).toContain('proc.rss_mib');
    expect(allKeys).toContain('proc.iowait_ticks');
    expect(allKeys).toContain('proc.read_kib_s');
    expect(allKeys).toContain('proc.write_kib_s');
    expect(allKeys).toContain('ssl.days_until_expiry');
  });

  it('should create per-favorite metric groups when favorites exist', () => {
    component.favorites.set([
      {
        id: 'fav-1', userId: 'user-1', clusterId: 'cluster-1',
        cmdlinePattern: '/usr/sbin/mysqld', displayName: 'MySQL',
        createdAt: '2024-01-01T00:00:00Z',
      },
    ]);
    const groups = component.metricGroups();
    const mysqlGroup = groups.find(g => g.label === 'MySQL (process)');
    expect(mysqlGroup).toBeTruthy();
    expect(mysqlGroup!.metrics.length).toBe(5);
    expect(mysqlGroup!.metrics[0].key).toBe('proc.cpu_pct::/usr/sbin/mysqld');
    expect(mysqlGroup!.metrics[0].label).toBe('MySQL CPU (%)');
  });

  it('should parse compound metric key and auto-fill dimension filter on create', () => {
    alertRuleServiceSpy['create'].mockReturnValue(of(mockRules[0]));
    component.formState = {
      clusterId: 'cluster-1',
      metricKey: 'proc.cpu_pct::/usr/sbin/mysqld',
      dimensionFilterJson: '',
      comparator: 'Above',
      warnEnabled: true,
      warnThreshold: 80,
      critEnabled: false,
      critThreshold: null,
      cooldownSeconds: 300,
      groupId: '',
      targetUserId: '',
      channelIds: [],
    };
    component.onCreate();
    expect(alertRuleServiceSpy['create']).toHaveBeenCalledWith(
      'cluster-1',
      expect.objectContaining({
        metricKey: 'proc.cpu_pct',
        dimensionFilterJson: '{"cmdline":"/usr/sbin/mysqld"}',
      }),
    );
  });

  it('should identify process metrics correctly', () => {
    expect(component.isProcessMetric('proc.cpu_pct')).toBe(true);
    expect(component.isProcessMetric('proc.iowait_ticks')).toBe(true);
    expect(component.isProcessMetric('cpu.total_pct')).toBe(false);
    expect(component.isProcessMetric('mem.free_mib')).toBe(false);
  });

  it('should open edit form with pre-filled values', () => {
    component.onEdit(mockRules[0]);
    expect(component.showForm()).toBe(true);
    expect(component.editingRuleId()).toBe('rule-1');
    expect(component.formState.metricKey).toBe('cpu.total_pct');
    expect(component.formState.comparator).toBe('Above');
    expect(component.formState.warnEnabled).toBe(true);
    expect(component.formState.warnThreshold).toBe(80);
    expect(component.formState.critEnabled).toBe(true);
    expect(component.formState.critThreshold).toBe(95);
    expect(component.formState.cooldownSeconds).toBe(300);
    expect(component.formState.groupId).toBe('');
  });

  it('should call update service on submit when editing', () => {
    alertRuleServiceSpy['update'].mockReturnValue(of(mockRules[0]));
    component.onEdit(mockRules[0]);
    component.formState.warnThreshold = 85;
    component.onSubmit();
    expect(alertRuleServiceSpy['update']).toHaveBeenCalledWith(
      'cluster-1',
      'rule-1',
      expect.objectContaining({ warnThreshold: 85 }),
    );
    expect(component.submitting()).toBe(false);
    expect(messageSpy['success']).toHaveBeenCalledWith('Alert rule updated');
  });

  it('should call create service on submit when not editing', () => {
    alertRuleServiceSpy['create'].mockReturnValue(of(mockRules[0]));
    component.onNewRule();
    component.formState = {
      clusterId: 'cluster-1',
      metricKey: 'mem.free_pct',
      dimensionFilterJson: '',
      comparator: 'Below',
      warnEnabled: true,
      warnThreshold: 20,
      critEnabled: false,
      critThreshold: null,
      cooldownSeconds: 300,
      groupId: '',
      targetUserId: '',
      channelIds: [],
    };
    component.onSubmit();
    expect(alertRuleServiceSpy['create']).toHaveBeenCalled();
    expect(alertRuleServiceSpy['update']).not.toHaveBeenCalled();
  });

  it('should handle update error', () => {
    const httpError = new HttpErrorResponse({
      status: 400,
      statusText: 'Bad Request',
      error: { error: 'Invalid comparator' },
    });
    alertRuleServiceSpy['update'].mockReturnValue(throwError(() => httpError));
    component.onEdit(mockRules[0]);
    component.onUpdate();
    expect(component.submitting()).toBe(false);
    expect(messageSpy['error']).toHaveBeenCalled();
  });

  it('should reset form on cancel', () => {
    component.onEdit(mockRules[0]);
    expect(component.showForm()).toBe(true);
    component.onCancelForm();
    expect(component.showForm()).toBe(false);
    expect(component.editingRuleId()).toBeNull();
    expect(component.formState.metricKey).toBe('');
  });

  it('should show New Rule form on onNewRule', () => {
    component.onNewRule();
    expect(component.showForm()).toBe(true);
    expect(component.editingRuleId()).toBeNull();
  });

  it('should not update when metricKey is empty', () => {
    component.editingRuleId.set('rule-1');
    component.formState.metricKey = '';
    component.formState.comparator = 'Above';
    component.onUpdate();
    expect(alertRuleServiceSpy['update']).not.toHaveBeenCalled();
  });

  it('should compute standaloneRules from rules without groupId', () => {
    component.rules.set([
      { ...mockRules[0], groupId: null },
      { ...mockRules[0], id: 'rule-2', groupId: 'group-1' },
    ]);
    expect(component.standaloneRules().length).toBe(1);
    expect(component.standaloneRules()[0].id).toBe('rule-1');
  });

  it('should open group form on onNewGroup', () => {
    component.onNewGroup();
    expect(component.showGroupForm()).toBe(true);
    expect(component.groupFormState.name).toBe('');
  });

  it('should create group and reload on success', () => {
    groupServiceSpy['create'].mockReturnValue(of({
      id: 'group-1',
      userId: 'user-1',
      clusterId: 'cluster-1',
      name: 'Test Group',
      cooldownSeconds: 300,
      channelsJson: null,
      createdAt: '2024-01-01T00:00:00Z',
      rules: [],
    }));
    component.groupFormState = { clusterId: 'cluster-1', name: 'Test Group', cooldownSeconds: 300 };
    component.onCreateGroup();
    expect(groupServiceSpy['create']).toHaveBeenCalled();
    expect(component.showGroupForm()).toBe(false);
    expect(messageSpy['success']).toHaveBeenCalledWith('Alert group created');
  });

  it('should not create group when required fields are empty', () => {
    component.groupFormState = { clusterId: '', name: '', cooldownSeconds: 300 };
    component.onCreateGroup();
    expect(groupServiceSpy['create']).not.toHaveBeenCalled();
  });

  it('should open group edit form with pre-filled values', () => {
    const group = {
      id: 'group-1',
      userId: 'user-1',
      clusterId: 'cluster-1',
      name: 'Test Group',
      cooldownSeconds: 600,
      channelsJson: null,
      createdAt: '2024-01-01T00:00:00Z',
      rules: [],
    };
    component.onEditGroup(group);
    expect(component.showGroupForm()).toBe(true);
    expect(component.editingGroupId()).toBe('group-1');
    expect(component.groupFormState.name).toBe('Test Group');
    expect(component.groupFormState.cooldownSeconds).toBe(600);
    expect(component.groupFormState.clusterId).toBe('cluster-1');
  });

  it('should call update service on group form submit when editing', () => {
    groupServiceSpy['update'].mockReturnValue(of({
      id: 'group-1',
      userId: 'user-1',
      clusterId: 'cluster-1',
      name: 'Updated Group',
      cooldownSeconds: 120,
      channelsJson: null,
      createdAt: '2024-01-01T00:00:00Z',
      rules: [],
    }));
    component.onEditGroup({
      id: 'group-1',
      userId: 'user-1',
      clusterId: 'cluster-1',
      name: 'Test Group',
      cooldownSeconds: 300,
      channelsJson: null,
      createdAt: '2024-01-01T00:00:00Z',
      rules: [],
    });
    component.groupFormState.name = 'Updated Group';
    component.groupFormState.cooldownSeconds = 120;
    component.onGroupFormSubmit();
    expect(groupServiceSpy['update']).toHaveBeenCalledWith(
      'cluster-1',
      'group-1',
      expect.objectContaining({ name: 'Updated Group', cooldownSeconds: 120 }),
    );
    expect(component.submitting()).toBe(false);
    expect(component.showGroupForm()).toBe(false);
    expect(messageSpy['success']).toHaveBeenCalledWith('Alert group updated');
  });

  it('should reset group form on cancel', () => {
    component.onEditGroup({
      id: 'group-1',
      userId: 'user-1',
      clusterId: 'cluster-1',
      name: 'Test Group',
      cooldownSeconds: 300,
      channelsJson: null,
      createdAt: '2024-01-01T00:00:00Z',
      rules: [],
    });
    expect(component.showGroupForm()).toBe(true);
    component.onCancelGroupForm();
    expect(component.showGroupForm()).toBe(false);
    expect(component.editingGroupId()).toBeNull();
    expect(component.groupFormState.name).toBe('');
  });

  it('should not update group when name is empty', () => {
    component.editingGroupId.set('group-1');
    component.groupFormState.name = '';
    component.onUpdateGroup();
    expect(groupServiceSpy['update']).not.toHaveBeenCalled();
  });

  it('should detect admin clusters when role is Owner or Admin', () => {
    component.clusters.set(mockClusters);
    const roles = new Map<string, string>();
    roles.set('cluster-1', 'Owner');
    component.clusterRoles.set(roles);
    expect(component.adminClusters().length).toBe(1);
    expect(component.hasAdminClusters()).toBe(true);
  });

  it('should not detect admin clusters when role is Manager', () => {
    component.clusters.set(mockClusters);
    const roles = new Map<string, string>();
    roles.set('cluster-1', 'Manager');
    component.clusterRoles.set(roles);
    expect(component.adminClusters().length).toBe(0);
    expect(component.hasAdminClusters()).toBe(false);
  });

  it('should show admin form fields when user is admin for selected cluster', () => {
    const roles = new Map<string, string>();
    roles.set('cluster-1', 'Admin');
    component.clusterRoles.set(roles);
    component.formState.clusterId = 'cluster-1';
    expect(component.isAdminForFormCluster()).toBe(true);
  });

  it('should not show admin form fields when user is Manager', () => {
    const roles = new Map<string, string>();
    roles.set('cluster-1', 'Manager');
    component.clusterRoles.set(roles);
    component.formState.clusterId = 'cluster-1';
    expect(component.isAdminForFormCluster()).toBe(false);
  });

  // VEZHA-105: a Viewer is read-only; creating a rule or a group needs Manager or higher.
  describe('creating needs Manager or higher (VEZHA-105)', () => {
    const rolesOf = (role: string): Map<string, string> => new Map([['cluster-1', role]]);

    it('offers the create actions to Owner, Admin and Manager', () => {
      component.clusters.set(mockClusters);
      for (const role of ['Owner', 'Admin', 'Manager']) {
        component.clusterRoles.set(rolesOf(role));
        expect(component.canCreateIn('cluster-1')).toBe(true);
        expect(component.creatableClusters().length).toBe(1);
        expect(component.canCreateAnywhere()).toBe(true);
      }
    });

    it('does not offer them to a Viewer', () => {
      component.clusters.set(mockClusters);
      component.clusterRoles.set(rolesOf('Viewer'));
      expect(component.canCreateIn('cluster-1')).toBe(false);
      expect(component.creatableClusters()).toEqual([]);
      expect(component.canCreateAnywhere()).toBe(false);
    });

    it('offers them to a platform admin whatever the member role', () => {
      component.clusters.set(mockClusters);
      component.clusterRoles.set(rolesOf('Viewer'));
      component.isPlatformAdmin.set(true);
      expect(component.canCreateIn('cluster-1')).toBe(true);
      expect(component.canCreateAnywhere()).toBe(true);
    });

    it('leaves a role my-role gave none for to the server (a legacy access-grant holder is ranked Owner)', () => {
      clusterServiceSpy['getMyRole'].mockReturnValue(of({ role: null, isPlatformAdmin: false }));
      component.ngOnInit();
      expect(component.canCreateIn('cluster-1')).toBe(true);
      expect(component.canCreateAnywhere()).toBe(true);
    });

    it('leaves a failed my-role lookup to the server', () => {
      clusterServiceSpy['getMyRole'].mockReturnValue(
        throwError(() => new HttpErrorResponse({ status: 403 })),
      );
      component.ngOnInit();
      expect(component.canCreateIn('cluster-1')).toBe(true);
      expect(component.canCreateAnywhere()).toBe(true);
    });

    it('offers nothing until my-role has answered (a Viewer never sees the buttons flash)', () => {
      clusterServiceSpy['getMyRole'].mockReturnValue(NEVER);
      fixture.detectChanges();
      expect(component.canCreateIn('cluster-1')).toBe(false);
      expect(component.canCreateAnywhere()).toBe(false);
      expect(component.creatableClusters()).toEqual([]);
      expect(fixture.nativeElement.querySelector('.header-actions')).toBeNull();
    });

    it('lists only the clusters where the caller may create', () => {
      const second: Cluster = { ...mockClusters[0], id: 'cluster-2', name: 'Staging' };
      component.clusters.set([...mockClusters, second]);
      component.clusterRoles.set(
        new Map([
          ['cluster-1', 'Viewer'],
          ['cluster-2', 'Manager'],
        ]),
      );
      expect(component.creatableClusters().map((c) => c.id)).toEqual(['cluster-2']);
      expect(component.canCreateAnywhere()).toBe(true);
    });

    it('learns the platform-admin flag and the role from my-role on init', () => {
      clusterServiceSpy['getMyRole'].mockReturnValue(of({ role: 'Viewer', isPlatformAdmin: false }));
      component.ngOnInit();
      expect(component.canCreateAnywhere()).toBe(false);
      clusterServiceSpy['getMyRole'].mockReturnValue(of({ role: 'Viewer', isPlatformAdmin: true }));
      component.ngOnInit();
      expect(component.canCreateAnywhere()).toBe(true);
    });

    it('hides the header buttons of a Viewer in the page', () => {
      clusterServiceSpy['getMyRole'].mockReturnValue(of({ role: 'Viewer', isPlatformAdmin: false }));
      fixture.detectChanges();
      expect(fixture.nativeElement.querySelector('.header-actions')).toBeNull();
    });

    it('shows the header buttons of a Manager in the page', () => {
      fixture.detectChanges();
      expect(fixture.nativeElement.querySelector('.header-actions')).not.toBeNull();
    });

    // QA: the Add rule button of a group, and the cluster choice of the create forms, in the page
    it('hides Add rule of a group in a cluster where the caller is a Viewer, and shows it to a Manager', () => {
      const group = {
        id: 'g1',
        userId: 'u1',
        clusterId: 'cluster-1',
        name: 'Group one',
        cooldownSeconds: 300,
        channelsJson: null,
        createdAt: '2026-01-01T00:00:00Z',
        rules: [],
      };
      const buttons = (): number =>
        fixture.nativeElement.querySelectorAll('.rule-actions button').length;
      fixture.detectChanges();
      component.clusters.set(mockClusters);
      component.groups.set([group]);
      component.clusterRoles.set(rolesOf('Manager'));
      fixture.detectChanges();
      const withAdd = buttons();
      expect(withAdd).toBeGreaterThan(0);
      component.clusterRoles.set(rolesOf('Viewer'));
      fixture.detectChanges();
      expect(buttons()).toBe(withAdd - 1);
      component.isPlatformAdmin.set(true);
      fixture.detectChanges();
      expect(buttons()).toBe(withAdd);
    });
  });

  it('should include targetUserId in create DTO when set', () => {
    alertRuleServiceSpy['create'].mockReturnValue(of(mockRules[0]));
    component.formState = {
      clusterId: 'cluster-1',
      metricKey: 'cpu.total_pct',
      dimensionFilterJson: '',
      comparator: 'Above',
      warnEnabled: true,
      warnThreshold: 80,
      critEnabled: false,
      critThreshold: null,
      cooldownSeconds: 300,
      groupId: '',
      targetUserId: 'other-user',
      channelIds: [],
    };
    component.onCreate();
    expect(alertRuleServiceSpy['create']).toHaveBeenCalledWith(
      'cluster-1',
      expect.objectContaining({ targetUserId: 'other-user' }),
    );
  });

  it('should serialize channelsJson when channel IDs are selected', () => {
    alertRuleServiceSpy['create'].mockReturnValue(of(mockRules[0]));
    component.formState = {
      clusterId: 'cluster-1',
      metricKey: 'cpu.total_pct',
      dimensionFilterJson: '',
      comparator: 'Above',
      warnEnabled: true,
      warnThreshold: 80,
      critEnabled: false,
      critThreshold: null,
      cooldownSeconds: 300,
      groupId: '',
      targetUserId: '',
      channelIds: ['ch-1', 'ch-2'],
    };
    component.onCreate();
    expect(alertRuleServiceSpy['create']).toHaveBeenCalledWith(
      'cluster-1',
      expect.objectContaining({ channelsJson: '["ch-1","ch-2"]' }),
    );
  });

  it('should not include channelsJson when no channels selected', () => {
    alertRuleServiceSpy['create'].mockReturnValue(of(mockRules[0]));
    component.formState = {
      clusterId: 'cluster-1',
      metricKey: 'cpu.total_pct',
      dimensionFilterJson: '',
      comparator: 'Above',
      warnEnabled: true,
      warnThreshold: 80,
      critEnabled: false,
      critThreshold: null,
      cooldownSeconds: 300,
      groupId: '',
      targetUserId: '',
      channelIds: [],
    };
    component.onCreate();
    const callArg = alertRuleServiceSpy['create'].mock.calls[0][1];
    expect(callArg.channelsJson).toBeUndefined();
  });

  it('should filter standalone rules by cluster', () => {
    component.rules.set([
      { ...mockRules[0], clusterId: 'cluster-1', groupId: null },
      { ...mockRules[0], id: 'rule-2', clusterId: 'cluster-2', groupId: null },
    ]);
    component.selectedFilterClusterId = 'cluster-1';
    const filtered = component.filteredStandaloneRules();
    expect(filtered.length).toBe(1);
    expect(filtered[0].clusterId).toBe('cluster-1');
  });

  it('should filter standalone rules by user', () => {
    component.rules.set([
      { ...mockRules[0], userId: 'user-1', targetUserId: null, groupId: null },
      { ...mockRules[0], id: 'rule-2', userId: 'user-2', targetUserId: 'user-3', groupId: null },
    ]);
    component.selectedFilterClusterId = 'cluster-1';
    component.selectedFilterUserId = 'user-3';
    const filtered = component.filteredStandaloneRules();
    expect(filtered.length).toBe(1);
    expect(filtered[0].id).toBe('rule-2');
  });

  it('should return all standalone rules when no filter is set', () => {
    component.rules.set([
      { ...mockRules[0], groupId: null },
      { ...mockRules[0], id: 'rule-2', groupId: null },
    ]);
    component.selectedFilterClusterId = '';
    component.selectedFilterUserId = '';
    expect(component.filteredStandaloneRules().length).toBe(2);
  });

  it('should return members for form cluster filtered to Manager+', () => {
    const members = new Map([
      ['cluster-1', [
        { userId: 'u1', email: 'a@b.com', name: 'Admin', role: 'Admin', createdAt: '' },
        { userId: 'u2', email: 'v@b.com', name: 'Viewer', role: 'Viewer', createdAt: '' },
        { userId: 'u3', email: 'm@b.com', name: 'Mgr', role: 'Manager', createdAt: '' },
      ]],
    ]);
    component.clusterMembers.set(members);
    component.formState.clusterId = 'cluster-1';
    const result = component.membersForFormCluster();
    expect(result.length).toBe(2);
    expect(result.map((m) => m.role)).toEqual(['Admin', 'Manager']);
  });

  it('should look up member name from clusterMembers', () => {
    const members = new Map([
      ['cluster-1', [
        { userId: 'u1', email: 'a@b.com', name: 'Alice', role: 'Admin', createdAt: '' },
      ]],
    ]);
    component.clusterMembers.set(members);
    expect(component.getMemberName('u1')).toBe('Alice');
  });

  it('should return truncated userId when member not found', () => {
    component.clusterMembers.set(new Map());
    expect(component.getMemberName('abcdefghijklmnop')).toBe('abcdefgh');
  });

  it('should load notification channels on init', () => {
    component.ngOnInit();
    expect(notificationServiceSpy['getChannels']).toHaveBeenCalled();
  });

  it('should load cluster roles on init', () => {
    component.ngOnInit();
    expect(clusterServiceSpy['getMyRole']).toHaveBeenCalledWith('cluster-1');
  });

  it('should load admin rules for clusters where user is Admin', () => {
    clusterServiceSpy['getMyRole'].mockReturnValue(
      of({ role: 'Admin', isPlatformAdmin: false }),
    );
    component.ngOnInit();
    expect(alertRuleServiceSpy['getByCluster']).toHaveBeenCalledWith('cluster-1');
    expect(clusterServiceSpy['getMembers']).toHaveBeenCalledWith('cluster-1');
  });

  it('should not load admin rules for non-admin clusters', () => {
    clusterServiceSpy['getMyRole'].mockReturnValue(
      of({ role: 'Viewer', isPlatformAdmin: false }),
    );
    component.ngOnInit();
    expect(alertRuleServiceSpy['getByCluster']).not.toHaveBeenCalled();
    expect(clusterServiceSpy['getMembers']).not.toHaveBeenCalled();
  });

  it('should merge admin rules without duplicates', () => {
    const adminRule: AlertRule = {
      ...mockRules[0],
      id: 'rule-admin',
      userId: 'other-user',
      targetUserId: 'user-1',
    };
    alertRuleServiceSpy['getByCluster'].mockReturnValue(of([mockRules[0], adminRule]));
    clusterServiceSpy['getMyRole'].mockReturnValue(
      of({ role: 'Owner', isPlatformAdmin: false }),
    );
    component.ngOnInit();
    const ruleIds = component.rules().map((r) => r.id);
    expect(ruleIds).toContain('rule-1');
    expect(ruleIds).toContain('rule-admin');
    expect(ruleIds.filter((id) => id === 'rule-1').length).toBe(1);
  });

  it('should populate channelIds when editing rule with channelsJson', () => {
    const ruleWithChannels: AlertRule = {
      ...mockRules[0],
      channelsJson: '["ch-1","ch-2"]',
    };
    component.onEdit(ruleWithChannels);
    expect(component.formState.channelIds).toEqual(['ch-1', 'ch-2']);
  });

  // VEZHA-119: on an update an absent field keeps the stored value, only null clears it.
  it('should send null groupId and channelsJson on update when both were emptied', () => {
    alertRuleServiceSpy['update'].mockReturnValue(of(mockRules[0]));
    component.onEdit({ ...mockRules[0], groupId: 'group-1', channelsJson: '["ch-1"]' });
    component.formState.groupId = '';
    component.formState.channelIds = [];
    component.onSubmit();
    const dto = alertRuleServiceSpy['update'].mock.calls[0][2];
    expect(dto.groupId).toBeNull();
    expect(dto.channelsJson).toBeNull();
    expect('groupId' in dto && 'channelsJson' in dto).toBe(true);
  });

  it('should send the group and the channels on update when they are still selected', () => {
    alertRuleServiceSpy['update'].mockReturnValue(of(mockRules[0]));
    component.onEdit({ ...mockRules[0], groupId: 'group-1', channelsJson: '["ch-1","ch-2"]' });
    component.onSubmit();
    expect(alertRuleServiceSpy['update']).toHaveBeenCalledWith(
      'cluster-1',
      'rule-1',
      expect.objectContaining({ groupId: 'group-1', channelsJson: '["ch-1","ch-2"]' }),
    );
  });

  it('should not send targetUserId on update', () => {
    alertRuleServiceSpy['update'].mockReturnValue(of(mockRules[0]));
    component.onEdit({ ...mockRules[0], targetUserId: 'target-user' });
    component.onSubmit();
    const dto = alertRuleServiceSpy['update'].mock.calls[0][2];
    expect('targetUserId' in dto).toBe(false);
  });

  it('should still leave groupId and channelsJson out of the create DTO when empty', () => {
    alertRuleServiceSpy['create'].mockReturnValue(of(mockRules[0]));
    component.formState = {
      clusterId: 'cluster-1',
      metricKey: 'cpu.total_pct',
      dimensionFilterJson: '',
      comparator: 'Above',
      warnEnabled: true,
      warnThreshold: 80,
      critEnabled: false,
      critThreshold: null,
      cooldownSeconds: 300,
      groupId: '',
      targetUserId: '',
      channelIds: [],
    };
    component.onCreate();
    const dto = alertRuleServiceSpy['create'].mock.calls[0][1];
    expect(dto.groupId).toBeUndefined();
    expect(dto.channelsJson).toBeUndefined();
  });

  it('should set empty channelIds when editing rule without channelsJson', () => {
    component.onEdit(mockRules[0]);
    expect(component.formState.channelIds).toEqual([]);
  });

  it('should default targetUserId to current user id in empty form', () => {
    const form = component['getEmptyForm']();
    expect(form.targetUserId).toBe('user-1');
  });

  it('should set targetUserId from rule when editing', () => {
    const ruleWithTarget: AlertRule = {
      ...mockRules[0],
      targetUserId: 'target-user',
    };
    component.onEdit(ruleWithTarget);
    expect(component.formState.targetUserId).toBe('target-user');
  });

  it('should filter groups by cluster', () => {
    component.groups.set([
      {
        id: 'g1', userId: 'u1', clusterId: 'cluster-1', name: 'G1',
        cooldownSeconds: 300, channelsJson: null, createdAt: '', rules: [],
      },
      {
        id: 'g2', userId: 'u1', clusterId: 'cluster-2', name: 'G2',
        cooldownSeconds: 300, channelsJson: null, createdAt: '', rules: [],
      },
    ]);
    component.selectedFilterClusterId = 'cluster-1';
    expect(component.filteredGroups().length).toBe(1);
    expect(component.filteredGroups()[0].id).toBe('g1');
  });
});
