import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { of, throwError } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { AdminClustersComponent } from './admin-clusters.component';
import { PlatformAdminService } from '../../core/api/platform-admin.service';
import {
  AdminClusterDetail,
  LicenseResponse,
} from '../../core/models/platform-admin.model';

describe('AdminClustersComponent', () => {
  let component: AdminClustersComponent;
  let fixture: ComponentFixture<AdminClustersComponent>;
  let adminServiceSpy: Record<string, ReturnType<typeof vi.fn>>;
  let messageSpy: Record<string, ReturnType<typeof vi.fn>>;
  let modalSpy: Record<string, ReturnType<typeof vi.fn>>;

  const mockClusters: AdminClusterDetail[] = [
    {
      id: 'c1',
      name: 'Alpha Cluster',
      ownerId: 'u1',
      ownerEmail: 'alice@test.com',
      customerId: 'cust1',
      customerName: 'AlphaCorp',
      createdAt: '2024-01-01T00:00:00Z',
      servers: [
        {
          id: 's1',
          name: 'srv-1',
          hostname: 'srv-1.test',
          os: 'Linux',
          lastSeenAt: '2024-01-15T00:00:00Z',
          activeLicenseLevel: 'Level720',
          activeLicenseId: 'lic-1',
        },
      ],
    },
    {
      id: 'c2',
      name: 'Beta Cluster',
      ownerId: 'u2',
      ownerEmail: 'bob@test.com',
      customerId: 'cust2',
      customerName: 'BetaInc',
      createdAt: '2024-02-01T00:00:00Z',
      servers: [],
    },
  ];

  const mockLicenses: LicenseResponse[] = [
    {
      id: 'lic-1',
      customerId: 'cust1',
      level: 'Level720',
      startDate: '2024-01-01',
      durationMonths: 12,
      endDate: '2025-01-01',
      pausedAt: null,
      pauseReason: null,
      createdByUserId: 'u1',
      createdAt: '2024-01-01T00:00:00Z',
      isActive: true,
      cancelledAt: null,
      cancelReason: null,
      cancelComment: null,
      deletedAt: null,
    },
  ];

  beforeEach(async () => {
    adminServiceSpy = {
      getClusters: vi.fn().mockReturnValue(of(mockClusters)),
      getLicenses: vi.fn().mockReturnValue(of(mockLicenses)),
      issueLicenseToServer: vi.fn().mockReturnValue(of(mockLicenses[0])),
      pauseLicense: vi.fn().mockReturnValue(of(mockLicenses[0])),
      unpauseLicense: vi.fn().mockReturnValue(of(mockLicenses[0])),
    };
    messageSpy = {
      success: vi.fn(),
      error: vi.fn(),
      warning: vi.fn(),
    };
    modalSpy = {
      create: vi.fn(),
      confirm: vi.fn(),
    };

    await TestBed.configureTestingModule({
      imports: [AdminClustersComponent],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: PlatformAdminService, useValue: adminServiceSpy },
        { provide: NzMessageService, useValue: messageSpy },
        { provide: NzModalService, useValue: modalSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(AdminClustersComponent);
    component = fixture.componentInstance;
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should load clusters on init', () => {
    component.ngOnInit();
    expect(adminServiceSpy['getClusters']).toHaveBeenCalled();
    expect(component.clusters().length).toBe(2);
    expect(component.loading()).toBe(false);
  });

  it('should load licenses for each unique customer', () => {
    component.ngOnInit();
    expect(adminServiceSpy['getLicenses']).toHaveBeenCalledWith('cust1');
    expect(adminServiceSpy['getLicenses']).toHaveBeenCalledWith('cust2');
  });

  it('should handle cluster loading error', () => {
    adminServiceSpy['getClusters'] = vi.fn().mockReturnValue(
      throwError(() => new Error('fail')),
    );
    component.ngOnInit();
    expect(component.loading()).toBe(false);
    expect(messageSpy['error']).toHaveBeenCalledWith(
      'Failed to load clusters',
    );
  });

  it('should filter clusters by name', () => {
    component.ngOnInit();
    component.searchTerm.set('Alpha');
    expect(component.filteredClusters().length).toBe(1);
    expect(component.filteredClusters()[0].name).toBe('Alpha Cluster');
  });

  it('should filter clusters by owner email', () => {
    component.ngOnInit();
    component.searchTerm.set('bob@');
    expect(component.filteredClusters().length).toBe(1);
    expect(component.filteredClusters()[0].ownerEmail).toBe('bob@test.com');
  });

  it('should filter clusters by customer name', () => {
    component.ngOnInit();
    component.searchTerm.set('betainc');
    expect(component.filteredClusters().length).toBe(1);
  });

  it('should return all clusters when search is empty', () => {
    component.ngOnInit();
    component.searchTerm.set('');
    expect(component.filteredClusters().length).toBe(2);
  });

  it('should toggle cluster expansion', () => {
    component.ngOnInit();
    const cluster = component.clusters()[0];
    expect(cluster.expanded).toBe(false);
    component.toggleExpand(cluster);
    expect(cluster.expanded).toBe(true);
    component.toggleExpand(cluster);
    expect(cluster.expanded).toBe(false);
  });

  it('should open issue license modal for a server', () => {
    component.ngOnInit();
    const cluster = component.clusters()[0];
    const server = cluster.servers[0];
    component.openIssueLicenseModal(cluster, server);
    expect(modalSpy['create']).toHaveBeenCalledWith(
      expect.objectContaining({
        nzTitle: 'Issue License to srv-1',
      }),
    );
  });

  it('should reset issue form defaults when opening modal', () => {
    component.ngOnInit();
    component.issueLevel = 'Total';
    component.issueDuration = 3;
    const cluster = component.clusters()[0];
    const server = cluster.servers[0];
    component.openIssueLicenseModal(cluster, server);
    expect(component.issueLevel).toBe('Level720');
    expect(component.issueDuration).toBe(12);
  });

  it('should set issueServerHasLicense based on server', () => {
    component.ngOnInit();
    const cluster = component.clusters()[0];
    const serverWithLicense = cluster.servers[0];
    component.openIssueLicenseModal(cluster, serverWithLicense);
    expect(component.issueServerHasLicense).toBe(true);

    const noLicenseServer = {
      ...serverWithLicense,
      activeLicenseId: null,
      activeLicenseLevel: null,
    };
    component.openIssueLicenseModal(cluster, noLicenseServer);
    expect(component.issueServerHasLicense).toBe(false);
  });

  it('should issue with calculated dates on submit', () => {
    component.ngOnInit();
    const cluster = component.clusters()[0];
    const server = cluster.servers[0];
    component.openIssueLicenseModal(cluster, server);

    const call = modalSpy['create'].mock.calls[0][0];
    component.issueLevel = 'Total';
    component.issueDuration = 6;
    call.nzOnOk();

    expect(adminServiceSpy['issueLicenseToServer'])
      .toHaveBeenCalledTimes(1);
    const dto = adminServiceSpy['issueLicenseToServer']
      .mock.calls[0][1];
    expect(dto.level).toBe('Total');
    expect(dto.startDate).toMatch(/^\d{4}-\d{2}-\d{2}$/);
  });

  it('should issue immediate + scheduled for unlicensed server', () => {
    component.ngOnInit();
    const cluster = component.clusters()[0];
    const server = {
      ...cluster.servers[0],
      activeLicenseId: null,
      activeLicenseLevel: null,
    };
    component.openIssueLicenseModal(cluster, server);

    const call = modalSpy['create'].mock.calls[0][0];
    call.nzOnOk();

    expect(adminServiceSpy['issueLicenseToServer'])
      .toHaveBeenCalledTimes(2);
  });

  it('should open pause modal', () => {
    component.openPauseModal(mockLicenses[0]);
    expect(modalSpy['confirm']).toHaveBeenCalledWith(
      expect.objectContaining({
        nzTitle: 'Pause License',
      }),
    );
  });

  it('should call unpause and reload on success', () => {
    component.ngOnInit();
    component.unpauseLicense(mockLicenses[0]);
    expect(adminServiceSpy['unpauseLicense']).toHaveBeenCalledWith('lic-1');
    expect(messageSpy['success']).toHaveBeenCalledWith('License unpaused');
  });

  it('should handle unpause error', () => {
    adminServiceSpy['unpauseLicense'] = vi.fn().mockReturnValue(
      throwError(() => ({
        error: { error: 'Not paused' },
        status: 400,
      })),
    );
    component.unpauseLicense(mockLicenses[0]);
    expect(messageSpy['error']).not.toHaveBeenCalled();
  });

  describe('pause server license modal', () => {
    it('should open pause modal with server name in title', () => {
      component.ngOnInit();
      const cluster = component.clusters()[0];
      const server = cluster.servers[0];
      component.openPauseServerLicenseModal(cluster, server);
      expect(modalSpy['create']).toHaveBeenCalledWith(
        expect.objectContaining({
          nzTitle: 'Pause License for srv-1',
          nzOkText: 'Pause',
          nzOkDanger: true,
        }),
      );
    });

    it('should reset pauseReason when opening modal', () => {
      component.ngOnInit();
      component.pauseReason = 'stale value';
      const cluster = component.clusters()[0];
      const server = cluster.servers[0];
      component.openPauseServerLicenseModal(cluster, server);
      expect(component.pauseReason).toBe('');
    });

    it('should warn when reason is empty on submit', () => {
      component.ngOnInit();
      const cluster = component.clusters()[0];
      const server = cluster.servers[0];
      component.openPauseServerLicenseModal(cluster, server);

      const call = modalSpy['create'].mock.calls[0][0];
      component.pauseReason = '   ';
      const result = call.nzOnOk();
      expect(result).toBe(false);
      expect(messageSpy['warning']).toHaveBeenCalledWith(
        'Reason is required',
      );
    });

    it('should call pauseLicense on valid submit', () => {
      component.ngOnInit();
      const cluster = component.clusters()[0];
      const server = cluster.servers[0];
      component.openPauseServerLicenseModal(cluster, server);

      const call = modalSpy['create'].mock.calls[0][0];
      component.pauseReason = 'Policy violation';
      call.nzOnOk();
      expect(adminServiceSpy['pauseLicense']).toHaveBeenCalledWith(
        'lic-1',
        { reason: 'Policy violation' },
      );
    });

    it('should reload clusters and licenses after pause', () => {
      component.ngOnInit();
      adminServiceSpy['getClusters'].mockClear();
      adminServiceSpy['getLicenses'].mockClear();

      const cluster = component.clusters()[0];
      const server = cluster.servers[0];
      component.openPauseServerLicenseModal(cluster, server);

      const call = modalSpy['create'].mock.calls[0][0];
      component.pauseReason = 'Violation';
      call.nzOnOk();

      expect(messageSpy['success']).toHaveBeenCalledWith(
        'License paused',
      );
      expect(adminServiceSpy['getClusters']).toHaveBeenCalled();
      expect(adminServiceSpy['getLicenses']).toHaveBeenCalledWith(
        'cust1',
      );
    });

    it('should handle pause error', () => {
      adminServiceSpy['pauseLicense'] = vi.fn().mockReturnValue(
        throwError(() => ({
          error: { error: 'Already paused' },
          status: 400,
        })),
      );
      component.ngOnInit();
      const cluster = component.clusters()[0];
      const server = cluster.servers[0];
      component.openPauseServerLicenseModal(cluster, server);

      const call = modalSpy['create'].mock.calls[0][0];
      component.pauseReason = 'Test';
      call.nzOnOk();
      expect(messageSpy['success']).not.toHaveBeenCalled();
    });
  });
});
