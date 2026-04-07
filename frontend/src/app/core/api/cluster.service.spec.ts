import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ClusterService } from './cluster.service';
import { Cluster, CreateClusterDto, UpdateClusterDto, AddClusterMemberDto } from '../models/cluster.model';

describe('ClusterService', () => {
  let service: ClusterService;
  let httpTesting: HttpTestingController;

  const mockCluster: Cluster = {
    id: 'cluster-1',
    ownerId: 'owner-1',
    name: 'Production',
    offlineThresholdSeconds: 120,
    createdAt: '2024-01-01T00:00:00Z',
    selectedCharts: null,
    enabledCollectors: null,
  };

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideHttpClient(),
        provideHttpClientTesting(),
      ],
    });

    service = TestBed.inject(ClusterService);
    httpTesting = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    httpTesting.verify();
  });

  it('should create an instance', () => {
    expect(service).toBeTruthy();
  });

  describe('getAll', () => {
    it('should GET /api/clusters', () => {
      service.getAll().subscribe((clusters) => {
        expect(clusters).toEqual([mockCluster]);
      });

      const req = httpTesting.expectOne('/api/clusters');
      expect(req.request.method).toBe('GET');
      req.flush([mockCluster]);
    });

    it('should return empty array when no clusters', () => {
      service.getAll().subscribe((clusters) => {
        expect(clusters).toEqual([]);
      });

      const req = httpTesting.expectOne('/api/clusters');
      req.flush([]);
    });
  });

  describe('getById', () => {
    it('should GET /api/clusters/:id', () => {
      service.getById('cluster-1').subscribe((cluster) => {
        expect(cluster).toEqual(mockCluster);
      });

      const req = httpTesting.expectOne('/api/clusters/cluster-1');
      expect(req.request.method).toBe('GET');
      req.flush(mockCluster);
    });
  });

  describe('create', () => {
    it('should POST to /api/clusters', () => {
      const dto: CreateClusterDto = {
        name: 'Staging',
      };

      service.create(dto).subscribe((cluster) => {
        expect(cluster).toEqual(mockCluster);
      });

      const req = httpTesting.expectOne('/api/clusters');
      expect(req.request.method).toBe('POST');
      expect(req.request.body).toEqual(dto);
      req.flush(mockCluster);
    });
  });

  describe('update', () => {
    it('should PUT to /api/clusters/:id', () => {
      const dto: UpdateClusterDto = { name: 'Updated' };

      service.update('cluster-1', dto).subscribe((cluster) => {
        expect(cluster).toEqual(mockCluster);
      });

      const req = httpTesting.expectOne('/api/clusters/cluster-1');
      expect(req.request.method).toBe('PUT');
      expect(req.request.body).toEqual(dto);
      req.flush(mockCluster);
    });
  });

  describe('addMember', () => {
    it('should POST to /api/clusters/:id/members', () => {
      const dto: AddClusterMemberDto = { email: 'user@example.com', role: 'admin' };

      service.addMember('cluster-1', dto).subscribe();

      const req = httpTesting.expectOne('/api/clusters/cluster-1/members');
      expect(req.request.method).toBe('POST');
      expect(req.request.body).toEqual(dto);
      req.flush(null);
    });
  });

  describe('removeMember', () => {
    it('should DELETE /api/clusters/:clusterId/members/:userId', () => {
      service.removeMember('cluster-1', 'user-1').subscribe();

      const req = httpTesting.expectOne('/api/clusters/cluster-1/members/user-1');
      expect(req.request.method).toBe('DELETE');
      req.flush(null);
    });
  });
});
