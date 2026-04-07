import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { AdminClustersComponent } from './admin-clusters.component';
import { PlatformAdminService } from '../../core/api/platform-admin.service';
import { AdminClusterDetail } from '../../core/models/platform-admin.model';

describe('AdminClustersComponent', () => {
  let component: AdminClustersComponent;
  let fixture: ComponentFixture<AdminClustersComponent>;
  let adminServiceSpy: Record<string, ReturnType<typeof vi.fn>>;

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
      selectedCharts: [],
      serverCount: 1,
      activeLicenseCount: 1,
      alertCount: 0,
      lastIncidentTitle: null,
      lastIncidentStartedAt: null,
      lastIncidentEndedAt: null,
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
      selectedCharts: [],
      serverCount: 0,
      activeLicenseCount: 0,
      alertCount: 0,
      lastIncidentTitle: 'Disk full',
      lastIncidentStartedAt: '2024-02-10T00:00:00Z',
      lastIncidentEndedAt: '2024-02-10T01:00:00Z',
    },
  ];

  beforeEach(async () => {
    adminServiceSpy = {
      getClusters: vi.fn().mockReturnValue(of(mockClusters)),
    };

    await TestBed.configureTestingModule({
      imports: [AdminClustersComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: PlatformAdminService, useValue: adminServiceSpy },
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

  it('should handle cluster loading error', () => {
    adminServiceSpy['getClusters'] = vi.fn().mockReturnValue(
      throwError(() => new HttpErrorResponse({
        error: 'Server Error',
        status: 500,
        statusText: 'Internal Server Error',
      })),
    );
    component.ngOnInit();
    expect(component.loading()).toBe(false);
    expect(component.errorMessage()).toContain('Failed to load clusters');
  });

  it('should handle non-HTTP loading error', () => {
    adminServiceSpy['getClusters'] = vi.fn().mockReturnValue(
      throwError(() => new Error('fail')),
    );
    component.ngOnInit();
    expect(component.loading()).toBe(false);
    expect(component.errorMessage()).toBe('Failed to load clusters.');
  });

  it('should filter clusters by name', () => {
    component.ngOnInit();
    component.searchTerm.set('Alpha');
    expect(component.filteredClusters().length).toBe(1);
    expect(component.filteredClusters()[0].name).toBe('Alpha Cluster');
  });

  it('should return all clusters when search is empty', () => {
    component.ngOnInit();
    component.searchTerm.set('');
    expect(component.filteredClusters().length).toBe(2);
  });

  it('should update searchTerm on onSearchInput', () => {
    component.onSearchInput('test');
    expect(component.searchTerm()).toBe('test');
    expect(component.pageIndex()).toBe(0);
  });

  it('should update page on onPageChange', () => {
    component.onPageChange({ pageIndex: 2, pageSize: 25 });
    expect(component.pageIndex()).toBe(2);
    expect(component.pageSize()).toBe(25);
  });

  it('should compute pagedClusters', () => {
    component.ngOnInit();
    expect(component.pagedClusters().length).toBe(2);
  });

  it('should format incident with no incident', () => {
    component.ngOnInit();
    expect(component.formatIncident(mockClusters[0])).toBe('-');
  });

  it('should format incident with ended incident', () => {
    component.ngOnInit();
    expect(component.formatIncident(mockClusters[1])).toBe('Disk full');
  });

  it('should format ongoing incident', () => {
    const ongoingCluster: AdminClusterDetail = {
      ...mockClusters[1],
      lastIncidentEndedAt: null,
    };
    expect(component.formatIncident(ongoingCluster)).toBe('Disk full (ongoing)');
  });

  it('should show title without owner name by default', () => {
    expect(component.title()).toBe('All Clusters');
  });

  it('should show title with owner name when set', () => {
    component.ownerName.set('AlphaCorp');
    expect(component.title()).toBe('Clusters for AlphaCorp');
  });
});
