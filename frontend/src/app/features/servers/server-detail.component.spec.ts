import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, ComponentRef } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter, Router } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { NzModalService } from 'ng-zorro-antd/modal';
import { NzMessageService } from 'ng-zorro-antd/message';
import { TranslateModule } from '@ngx-translate/core';
import { ServerDetailComponent } from './server-detail.component';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import { McpApiService } from '../../core/api/mcp-api.service';
import { Server } from '../../core/models/server.model';

describe('ServerDetailComponent', () => {
  let component: ServerDetailComponent;
  let fixture: ComponentFixture<ServerDetailComponent>;
  let componentRef: ComponentRef<ServerDetailComponent>;
  let serverServiceSpy: Record<string, ReturnType<typeof vi.fn>>;
  let clusterServiceSpy: Record<string, ReturnType<typeof vi.fn>>;
  let messageSpy: Record<string, ReturnType<typeof vi.fn>>;
  let modalSpy: Record<string, ReturnType<typeof vi.fn>>;
  let mcpSpy: Record<string, ReturnType<typeof vi.fn>>;
  let router: Router;

  const mockServer: Server = {
    id: 'server-1',
    clusterId: 'cluster-1',
    name: 'web-01',
    hostname: 'web-01.example.com',
    os: 'Linux 5.15',
    pinnedIp: '10.0.0.1',
    platformPaused: false,
    ingestMode: 'Active',
    createdAt: '2024-01-01T00:00:00Z',
    effectiveLicenseLevel: '360',
    alias: null,
    agentVersion: '0.2.0',
    latestAgentVersion: '0.2.0',
    arch: 'x86_64',
    lastIp: '10.0.0.1',
  };

  const mockAssignments = [
    {
      id: 'a1',
      serverId: 'server-1',
      licenseId: 'lic-12345678-abcd',
      activatesAt: '2024-01-01',
      deactivatedAt: null,
      isPending: false,
      level: '720',
      durationMonths: 12,
      endDate: '2025-01-01',
    },
  ];

  beforeEach(async () => {
    serverServiceSpy = {
      getById: vi.fn().mockReturnValue(of(mockServer)),
      getLicenseAssignments: vi.fn().mockReturnValue(of(mockAssignments)),
      getLicenseLog: vi.fn().mockReturnValue(of([])),
      update: vi.fn().mockReturnValue(of(mockServer)),
    };
    clusterServiceSpy = {
      getMyRole: vi.fn().mockReturnValue(
        of({ role: 'Owner', isPlatformAdmin: false }),
      ),
    };
    messageSpy = {
      success: vi.fn(),
      error: vi.fn(),
    };
    modalSpy = { info: vi.fn() };
    mcpSpy = {
      getServerSettings: vi.fn().mockReturnValue(
        of({
          serverId: 'server-1', serverName: 'web-01', mode: 'off', effectiveMode: 'off', fullUntil: null,
          fullActive: false, roots: [], updatedAt: null, updatedBy: null, agentCapable: true,
          identityVerified: true, platformPaused: false,
        }),
      ),
    };

    await TestBed.configureTestingModule({
      imports: [ServerDetailComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: ServerService, useValue: serverServiceSpy },
        { provide: ClusterService, useValue: clusterServiceSpy },
        { provide: McpApiService, useValue: mcpSpy },
        { provide: NzModalService, useValue: modalSpy },
        { provide: NzMessageService, useValue: messageSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(ServerDetailComponent);
    component = fixture.componentInstance;
    componentRef = fixture.componentRef;
    router = TestBed.inject(Router);

    componentRef.setInput('clusterId', 'cluster-1');
    componentRef.setInput('id', 'server-1');
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should load server on init', () => {
    component.ngOnInit();
    expect(serverServiceSpy['getById']).toHaveBeenCalledWith('cluster-1', 'server-1');
    expect(component.server()).toEqual(mockServer);
    expect(component.loading()).toBe(false);
  });

  it('should set error message on HttpErrorResponse', () => {
    const httpError = new HttpErrorResponse({ status: 404, statusText: 'Not Found' });
    serverServiceSpy['getById'] = vi.fn().mockReturnValue(throwError(() => httpError));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load server: Not Found');
    expect(component.loading()).toBe(false);
  });

  it('should set generic error on non-HTTP error', () => {
    serverServiceSpy['getById'] = vi.fn().mockReturnValue(
      throwError(() => new Error('fail')),
    );

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load server.');
  });

  it('should navigate to live view', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.server.set(mockServer);

    component.navigateToLiveView();

    expect(router.navigate).toHaveBeenCalledWith(['/clusters', 'cluster-1', 'servers', 'server-1', 'live-view']);
  });

  it('should not navigate to live view when server is null', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.server.set(null);

    component.navigateToLiveView();

    expect(router.navigate).not.toHaveBeenCalled();
  });

  it('should navigate to cluster servers', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.server.set(mockServer);

    component.navigateToClusterServers();

    expect(router.navigate).toHaveBeenCalledWith(['/clusters', 'cluster-1', 'servers']);
  });

  it('should not navigate to cluster servers when server is null', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.server.set(null);

    component.navigateToClusterServers();

    expect(router.navigate).not.toHaveBeenCalled();
  });

  it('should load license assignments on init', () => {
    component.ngOnInit();
    expect(serverServiceSpy['getLicenseAssignments']).toHaveBeenCalledWith('cluster-1', 'server-1');
    expect(component.assignments().length).toBe(1);
    expect(component.assignments()[0].level).toBe('720');
    expect(component.assignments()[0].durationMonths).toBe(12);
    expect(component.assignments()[0].endDate).toBe('2025-01-01');
  });

  describe('alias editing', () => {
    beforeEach(() => {
      component.ngOnInit();
    });

    it('should set isAdmin based on cluster role', () => {
      expect(component.isAdmin()).toBe(true);
    });

    it('should start alias edit with current alias or hostname', () => {
      component.startAliasEdit();
      expect(component.editingAlias()).toBe(true);
      expect(component.aliasValue).toBe('web-01.example.com');
    });

    it('should start alias edit with alias when set', () => {
      component.server.set({ ...mockServer, alias: 'my-alias' });
      component.startAliasEdit();
      expect(component.aliasValue).toBe('my-alias');
    });

    it('should cancel alias edit', () => {
      component.startAliasEdit();
      component.cancelAliasEdit();
      expect(component.editingAlias()).toBe(false);
    });

    it('should save alias and update server', () => {
      const updated = { ...mockServer, alias: 'new-alias' };
      serverServiceSpy['update'] = vi.fn().mockReturnValue(of(updated));

      component.startAliasEdit();
      component.aliasValue = 'new-alias';
      component.saveAlias();

      expect(serverServiceSpy['update']).toHaveBeenCalledWith(
        'cluster-1',
        'server-1',
        { alias: 'new-alias' },
      );
      expect(component.server()).toEqual(updated);
      expect(component.editingAlias()).toBe(false);
      expect(messageSpy['success']).toHaveBeenCalledWith('Alias updated');
    });

    it('should send empty alias when matching hostname', () => {
      serverServiceSpy['update'] = vi.fn().mockReturnValue(of(mockServer));

      component.startAliasEdit();
      component.aliasValue = 'web-01.example.com';
      component.saveAlias();

      expect(serverServiceSpy['update']).toHaveBeenCalledWith(
        'cluster-1',
        'server-1',
        { alias: '' },
      );
    });

    it('should handle alias save error', () => {
      serverServiceSpy['update'] = vi.fn().mockReturnValue(
        throwError(() => new Error('fail')),
      );

      component.startAliasEdit();
      component.aliasValue = 'new-alias';
      component.saveAlias();

      expect(component.savingAlias()).toBe(false);
      expect(messageSpy['error']).toHaveBeenCalledWith('Failed to update alias');
    });

    it('should not save when server is null', () => {
      component.server.set(null);
      component.saveAlias();
      expect(serverServiceSpy['update']).not.toHaveBeenCalled();
    });

    it('should not start alias edit when isAdmin is false', () => {
      clusterServiceSpy['getMyRole'] = vi.fn().mockReturnValue(
        of({ role: 'Viewer', isPlatformAdmin: false }),
      );
      component.ngOnInit();
      expect(component.isAdmin()).toBe(false);
    });
  });

  // VEZHA-25 A6: the MCP card of the server page shows itself to the roles the backend lets read
  // the MCP settings (Owner, Admin, platform admin, legacy grant holder) and asks nothing for
  // anyone else.
  describe('MCP card (VEZHA-25 A6)', () => {
    const card = (): HTMLElement | null =>
      fixture.nativeElement.querySelector('[data-testid="mcp-server-card"]');

    function render(role: { role: string | null; isPlatformAdmin: boolean } | HttpErrorResponse): void {
      clusterServiceSpy['getMyRole'] = vi.fn().mockReturnValue(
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
      it(`shows the card to ${label}`, () => {
        render(role);
        expect(card()).not.toBeNull();
        expect(mcpSpy['getServerSettings']).toHaveBeenCalledWith('cluster-1', 'server-1');
      });
    }

    it('shows the card to a legacy grant holder (my-role 403 after the server loaded)', () => {
      render(new HttpErrorResponse({ status: 403 }));
      expect(component.grantHolder()).toBe(true);
      expect(card()).not.toBeNull();
    });

    for (const [label, role] of [
      ['a Manager', { role: 'Manager', isPlatformAdmin: false }],
      ['a Viewer', { role: 'Viewer', isPlatformAdmin: false }],
    ] as const) {
      it(`shows no card to ${label} and asks the backend nothing`, () => {
        render(role);
        expect(card()).toBeNull();
        expect(mcpSpy['getServerSettings']).not.toHaveBeenCalled();
      });
    }

    it('shows no card when my-role fails for another reason (fail closed)', () => {
      render(new HttpErrorResponse({ status: 500 }));
      expect(component.grantHolder()).toBe(false);
      expect(card()).toBeNull();
      expect(mcpSpy['getServerSettings']).not.toHaveBeenCalled();
    });
  });
});
