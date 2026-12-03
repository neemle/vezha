import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, ComponentRef } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter, Router } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { ClusterDetailComponent } from './cluster-detail.component';
import { ClusterService } from '../../core/api/cluster.service';
import { McpApiService } from '../../core/api/mcp-api.service';
import { ServerService } from '../../core/api/server.service';
import { Cluster } from '../../core/models/cluster.model';

// The FIRST render of this page in a worker pays the lazy-load and JIT cost, 3-10x a warm one,
// and under CPU load (cargo beside containers, load average 20+) the first rendering case
// ('shows a Web Stats checkbox on the page') crossed the 5 s default. The first render is done
// once in beforeAll, outside the budget of any assertion; the cases keep a ceiling a loaded host
// cannot reach. Neither changes what is asserted.
const CASE_TIMEOUT_MS = 20_000;
const WARM_UP_TIMEOUT_MS = 60_000;

describe('ClusterDetailComponent', { timeout: CASE_TIMEOUT_MS }, () => {
  let component: ClusterDetailComponent;
  let fixture: ComponentFixture<ClusterDetailComponent>;
  let componentRef: ComponentRef<ClusterDetailComponent>;
  let clusterServiceSpy: any;
  let messageSpy: any;
  let modalSpy: any;
  let mcpSpy: any;
  let serverServiceSpy: any;
  let router: Router;

  const mockCluster: Cluster = {
    id: 'cluster-1',
    ownerId: 'owner-1',
    name: 'Production',
    offlineThresholdSeconds: 120,
    createdAt: '2024-01-01T00:00:00Z',
    selectedCharts: null,
    enabledCollectors: null,
  };

  beforeAll(async () => {
    await setUp();
    component.ngOnInit();
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.destroy();
    TestBed.resetTestingModule();
  }, WARM_UP_TIMEOUT_MS);

  beforeEach(setUp);

  async function setUp(): Promise<void> {
    clusterServiceSpy = {
      getById: vi.fn(),
      update: vi.fn(),
      getMembers: vi.fn(),
      getInvitations: vi.fn(),
      getMyRole: vi.fn(),
    };
    messageSpy = { success: vi.fn(), error: vi.fn() };
    modalSpy = { confirm: vi.fn() };
    clusterServiceSpy.getById.mockReturnValue(of(mockCluster));
    clusterServiceSpy.getMembers.mockReturnValue(of([]));
    clusterServiceSpy.getInvitations.mockReturnValue(of([]));
    clusterServiceSpy.getMyRole.mockReturnValue(of({ role: 'Owner', isPlatformAdmin: false }));
    mcpSpy = { listTokens: vi.fn().mockReturnValue(of({ tokens: [], activeCount: 0, limit: 20 })) };
    serverServiceSpy = { getByCluster: vi.fn().mockReturnValue(of([])) };

    await TestBed.configureTestingModule({
      imports: [ClusterDetailComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: ClusterService, useValue: clusterServiceSpy },
        { provide: McpApiService, useValue: mcpSpy },
        { provide: ServerService, useValue: serverServiceSpy },
        { provide: NzMessageService, useValue: messageSpy },
        { provide: NzModalService, useValue: modalSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(ClusterDetailComponent);
    component = fixture.componentInstance;
    componentRef = fixture.componentRef;
    router = TestBed.inject(Router);

    componentRef.setInput('id', 'cluster-1');
  }

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should load cluster on init', () => {
    component.ngOnInit();
    expect(clusterServiceSpy.getById).toHaveBeenCalledWith('cluster-1');
    expect(component.cluster()).toEqual(mockCluster);
    expect(component.loading()).toBe(false);
    expect(component.editName).toBe('Production');
    expect(component.editOfflineThreshold).toBe(120);
  });

  it('should set error message on loading failure with HttpErrorResponse', () => {
    const httpError = new HttpErrorResponse({ status: 404, statusText: 'Not Found' });
    clusterServiceSpy.getById.mockReturnValue(throwError(() => httpError));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load cluster: Not Found');
    expect(component.loading()).toBe(false);
  });

  it('should set generic error on loading failure with non-HTTP error', () => {
    clusterServiceSpy.getById.mockReturnValue(throwError(() => new Error('fail')));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load cluster.');
  });

  it('should navigate to servers', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.cluster.set(mockCluster);
    component.navigateToServers();
    expect(router.navigate).toHaveBeenCalledWith(['/clusters', 'cluster-1', 'servers']);
  });

  it('should not navigate to servers when cluster is null', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.cluster.set(null);
    component.navigateToServers();
    expect(router.navigate).not.toHaveBeenCalled();
  });

  it('should navigate to incidents', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.cluster.set(mockCluster);
    component.navigateToIncidents();
    expect(router.navigate).toHaveBeenCalledWith(['/clusters', 'cluster-1', 'incidents']);
  });

  it('should navigate to audit', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.cluster.set(mockCluster);
    component.navigateToAudit();
    expect(router.navigate).toHaveBeenCalledWith(['/clusters', 'cluster-1', 'audit']);
  });

  it('should update cluster with name only', () => {
    const updated = { ...mockCluster, name: 'Updated' };
    clusterServiceSpy.update.mockReturnValue(of(updated));

    component.editName = 'Updated';
    component.editOfflineThreshold = null;
    component.onUpdate();

    expect(clusterServiceSpy.update).toHaveBeenCalledWith('cluster-1', { name: 'Updated' });
    expect(component.cluster()).toEqual(updated);
    expect(component.saving()).toBe(false);
    expect(messageSpy.success).toHaveBeenCalledWith('Cluster updated');
  });

  it('should handle update error', () => {
    const httpError = new HttpErrorResponse({ status: 400, statusText: 'Bad Request' });
    clusterServiceSpy.update.mockReturnValue(throwError(() => httpError));

    component.editName = 'Updated';
    component.onUpdate();

    expect(component.saving()).toBe(false);
    expect(messageSpy.error).toHaveBeenCalledWith('Failed to update: Bad Request');
  });

  // VEZHA-155: the web collectors (agent feature 16, backend name `web_stats`) were missing from the
  // list, so saving the metric selection from this page removed them from the cluster's policy.
  describe('monitored metrics (collectors)', () => {
    const savedIds = (): string[] => clusterServiceSpy.update.mock.calls.at(-1)[1].enabledCollectors;

    beforeEach(() => {
      clusterServiceSpy.update.mockReturnValue(of(mockCluster));
    });

    it('offers Web Stats as the backend name web_stats', () => {
      expect(component.collectorOptions).toContainEqual({ id: 'web_stats', label: 'Web Stats' });
    });

    it('defaults to every offered collector, web_stats included, from one list', () => {
      expect(component.ALL_COLLECTORS).toEqual(component.collectorOptions.map((o) => o.id));
      expect(component.ALL_COLLECTORS).toContain('web_stats');
      expect([...component.enabledCollectorSet()].sort()).toEqual([...component.ALL_COLLECTORS].sort());
    });

    it('shows a Web Stats checkbox on the page', () => {
      component.ngOnInit();
      fixture.detectChanges();
      const labels = Array.from<HTMLElement>(
        fixture.nativeElement.querySelectorAll('.metrics-card label[nz-checkbox]'),
      ).map((l) => l.textContent?.trim());
      expect(labels).toContain('Web Stats');
      expect(labels).toHaveLength(component.collectorOptions.length);
    });

    it('saves web_stats for a cluster that never saved its metrics (null = all)', () => {
      component.ngOnInit();
      component.saveCollectors();
      expect(savedIds().sort()).toEqual([...component.ALL_COLLECTORS].sort());
      expect(savedIds()).toContain('web_stats');
    });

    it('keeps web_stats when another metric is unchecked and saved', () => {
      component.ngOnInit();
      component.toggleCollector('ssl', false);
      component.saveCollectors();
      expect(savedIds()).toContain('web_stats');
      expect(savedIds()).not.toContain('ssl');
    });

    it('shows web_stats unchecked for a saved list without it, and saves it once checked', () => {
      clusterServiceSpy.getById.mockReturnValue(
        of({ ...mockCluster, enabledCollectors: ['cpu', 'memory'] }),
      );
      component.ngOnInit();
      expect(component.enabledCollectorSet().has('web_stats')).toBe(false);
      component.toggleCollector('web_stats', true);
      component.saveCollectors();
      expect(savedIds().sort()).toEqual(['cpu', 'memory', 'web_stats']);
    });

    it('saving does not drop an id the page does not know (round trip of unknown ids)', () => {
      clusterServiceSpy.getById.mockReturnValue(
        of({ ...mockCluster, enabledCollectors: ['cpu', 'web_stats', 'some_future_collector'] }),
      );
      component.ngOnInit();
      component.toggleCollector('cpu', false);
      component.saveCollectors();
      expect(savedIds().sort()).toEqual(['some_future_collector', 'web_stats']);
    });
  });

  // VEZHA-169: a string `nzContent` is rendered as HTML, and a cluster name is text a user typed
  describe('the delete confirmation shows the cluster name as text', () => {
    it('escapes markup in the name', () => {
      componentRef.setInput('id', 'cluster-1');
      component.cluster.set({ ...mockCluster, name: '<img src=x onerror=alert(1)>"&\'' });

      component.confirmDeleteCluster();

      const html = modalSpy.confirm.mock.calls[0][0].nzContent as string;
      expect(html).not.toMatch(/<img/i);
      expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;&quot;&amp;&#39;');
    });

    it('shows an ordinary name unchanged', () => {
      component.cluster.set(mockCluster);

      component.confirmDeleteCluster();

      expect(modalSpy.confirm.mock.calls[0][0].nzContent).toBe(
        'Are you sure you want to delete "Production"? This action cannot be undone.',
      );
    });
  });

  // VEZHA-207: the Audit button is offered only to a caller the backend lets read the audit
  // (`get_audit_by_cluster`: Owner, Admin, platform admin, legacy grant holder; 403 0x00070005
  // for a Viewer or Manager). The server stays the authority; this only keeps the UI from
  // offering a click into a refusal.
  describe('Audit button gating (VEZHA-207)', () => {
    const auditButton = (): HTMLElement | null =>
      fixture.nativeElement.querySelector('[data-testid="cluster-audit-button"]');

    function render(
      role: { role: string | null; isPlatformAdmin: boolean } | Error | HttpErrorResponse,
    ): void {
      clusterServiceSpy.getMyRole.mockReturnValue(
        role instanceof Error || role instanceof HttpErrorResponse
          ? throwError(() => role)
          : of(role),
      );
      component.ngOnInit();
      fixture.detectChanges();
    }

    it('shows the button to an Owner', () => {
      render({ role: 'Owner', isPlatformAdmin: false });
      expect(clusterServiceSpy.getMyRole).toHaveBeenCalledWith('cluster-1');
      expect(auditButton()).not.toBeNull();
    });

    it('shows the button to an Admin', () => {
      render({ role: 'Admin', isPlatformAdmin: false });
      expect(auditButton()).not.toBeNull();
    });

    it('hides the button from a Manager', () => {
      render({ role: 'Manager', isPlatformAdmin: false });
      expect(component.canReadAudit()).toBe(false);
      expect(auditButton()).toBeNull();
    });

    it('hides the button from a Viewer', () => {
      render({ role: 'Viewer', isPlatformAdmin: false });
      expect(component.canReadAudit()).toBe(false);
      expect(auditButton()).toBeNull();
    });

    it('shows the button to a platform admin who is not a member', () => {
      render({ role: null, isPlatformAdmin: true });
      expect(auditButton()).not.toBeNull();
    });

    it('shows the button to a legacy grant holder (my-role 403 after the cluster loaded)', () => {
      render(new HttpErrorResponse({ status: 403 }));
      expect(auditButton()).not.toBeNull();
    });

    it('hides the button while the role is unknown or cannot be read (fail closed)', () => {
      render(new HttpErrorResponse({ status: 500 }));
      expect(auditButton()).toBeNull();
    });
  });

  // VEZHA-208 S7c: the entry to the cluster notification channels. The backend lets Owner, Admin
  // and Manager (and a platform admin or a legacy grant holder, ranked as Owner) list the
  // channels; a Viewer gets 403 0x00110002, so the button is not offered to one.
  describe('Notification channels button (VEZHA-208 S7c)', () => {
    const button = (): HTMLElement | null =>
      fixture.nativeElement.querySelector('[data-testid="cluster-channels-button"]');

    function render(role: { role: string | null; isPlatformAdmin: boolean } | HttpErrorResponse): void {
      clusterServiceSpy.getMyRole.mockReturnValue(
        role instanceof HttpErrorResponse ? throwError(() => role) : of(role),
      );
      component.ngOnInit();
      fixture.detectChanges();
    }

    for (const [label, role] of [
      ['an Owner', { role: 'Owner', isPlatformAdmin: false }],
      ['an Admin', { role: 'Admin', isPlatformAdmin: false }],
      ['a Manager', { role: 'Manager', isPlatformAdmin: false }],
      ['a platform admin who is not a member', { role: null, isPlatformAdmin: true }],
    ] as const) {
      it(`shows the button to ${label}`, () => {
        render(role);
        expect(button()).not.toBeNull();
      });
    }

    it('shows the button to a legacy grant holder (my-role 403 after the cluster loaded)', () => {
      render(new HttpErrorResponse({ status: 403 }));
      expect(button()).not.toBeNull();
    });

    it('hides the button from a Viewer and while the role cannot be read (fail closed)', () => {
      render({ role: 'Viewer', isPlatformAdmin: false });
      expect(component.canUseChannels()).toBe(false);
      expect(button()).toBeNull();
      render(new HttpErrorResponse({ status: 500 }));
      expect(button()).toBeNull();
    });

    it('goes to the cluster notification channels route', () => {
      vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
      component.cluster.set(mockCluster);
      component.navigateToChannels();
      expect(router.navigate).toHaveBeenCalledWith(['/clusters', 'cluster-1', 'notification-channels']);
    });
  });

  // VEZHA-25 A6: the MCP token card on the cluster page. It shows itself to the roles the backend
  // lets list tokens (Owner, Admin, platform admin, grant holder) and asks the backend nothing
  // for anybody else; the member card says a changed role revokes the member's tokens.
  describe('MCP token card (VEZHA-25 A6)', () => {
    const card = (): HTMLElement | null =>
      fixture.nativeElement.querySelector('[data-testid="mcp-tokens-card"]');

    function render(role: { role: string | null; isPlatformAdmin: boolean } | HttpErrorResponse): void {
      clusterServiceSpy.getMyRole.mockReturnValue(
        role instanceof HttpErrorResponse ? throwError(() => role) : of(role),
      );
      component.ngOnInit();
      fixture.detectChanges();
    }

    for (const [label, role] of [
      ['an Owner', { role: 'Owner', isPlatformAdmin: false }],
      ['an Admin', { role: 'Admin', isPlatformAdmin: false }],
      ['a platform admin who is not a member', { role: null, isPlatformAdmin: true }],
    ] as const) {
      it(`shows the card to ${label} and lists the tokens of this cluster`, () => {
        render(role);
        expect(card()).not.toBeNull();
        expect(mcpSpy.listTokens).toHaveBeenCalledWith('cluster-1');
      });
    }

    it('shows the card to a legacy grant holder (my-role 403 after the cluster loaded)', () => {
      render(new HttpErrorResponse({ status: 403 }));
      expect(card()).not.toBeNull();
      expect(mcpSpy.listTokens).toHaveBeenCalledWith('cluster-1');
    });

    for (const [label, role] of [
      ['a Manager', { role: 'Manager', isPlatformAdmin: false }],
      ['a Viewer', { role: 'Viewer', isPlatformAdmin: false }],
    ] as const) {
      it(`shows no card to ${label} and asks the backend nothing`, () => {
        render(role);
        expect(card()).toBeNull();
        expect(mcpSpy.listTokens).not.toHaveBeenCalled();
      });
    }

    it('shows no card while the role cannot be read (fail closed)', () => {
      render(new HttpErrorResponse({ status: 500 }));
      expect(card()).toBeNull();
      expect(mcpSpy.listTokens).not.toHaveBeenCalled();
    });

    it('the member table scrolls inside its own box instead of widening a phone-width page (QA-A6-F01)', () => {
      clusterServiceSpy.getMembers.mockReturnValue(
        of([{ userId: 'u1', email: 'owner@example.com', role: 'Owner' }] as never),
      );
      render({ role: 'Owner', isPlatformAdmin: false });
      const box = fixture.nativeElement.querySelector('.table-scroll') as HTMLElement | null;
      expect(box).not.toBeNull();
      expect(box!.querySelector('table')).not.toBeNull();
      expect(box!.textContent).toContain('owner@example.com');
    });

    it('tells on the member card that a removed, demoted or promoted member loses the tokens he created', () => {
      render({ role: 'Owner', isPlatformAdmin: false });
      const note = fixture.nativeElement.querySelector('[data-testid="members-mcp-note"]');
      expect(note).not.toBeNull();
    });
  });
});
