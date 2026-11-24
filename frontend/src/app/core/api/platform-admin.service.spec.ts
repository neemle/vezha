import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { PlatformAdminService } from './platform-admin.service';
import { UserLicense } from '../models/platform-admin.model';
import { GeoBlock, CreateGeoBlockDto } from '../models/geo-block.model';

describe('PlatformAdminService', () => {
  let service: PlatformAdminService;
  let httpTesting: HttpTestingController;

  const mockUser: UserLicense = {
    id: 'user-1',
    email: 'acme@example.com',
    name: 'Acme Corp',
    isPlatformAdmin: false,
    licenseLevel: 'Level360',
    licenseExpiresAt: '2025-12-31T00:00:00Z',
    platformPaused: false,
    ipMismatchPolicy: 'Reject',
    createdAt: '2024-01-01T00:00:00Z',
    isInGracePeriod: false,
    effectiveLicenseLevel: '360',
  };

  const mockGeoBlock: GeoBlock = {
    id: 'block-1',
    userId: 'user-1',
    level: 'Country',
    code: 'RU',
    createdAt: '2024-01-01T00:00:00Z',
  };

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideHttpClient(),
        provideHttpClientTesting(),
      ],
    });

    service = TestBed.inject(PlatformAdminService);
    httpTesting = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    httpTesting.verify();
  });

  it('should create an instance', () => {
    expect(service).toBeTruthy();
  });

  describe('getUsers', () => {
    it('should GET /api/platform-admin/users', () => {
      service.getUsers().subscribe((users) => {
        expect(users).toEqual([mockUser]);
      });

      const req = httpTesting.expectOne('/api/platform-admin/users');
      expect(req.request.method).toBe('GET');
      req.flush([mockUser]);
    });

    it('should return empty array when no users', () => {
      service.getUsers().subscribe((users) => {
        expect(users).toEqual([]);
      });

      const req = httpTesting.expectOne('/api/platform-admin/users');
      req.flush([]);
    });
  });

  describe('getGeoBlocks', () => {
    it('should GET /api/platform-admin/geo-blocks/user/:userId', () => {
      service.getGeoBlocks('user-1').subscribe((blocks) => {
        expect(blocks).toEqual([mockGeoBlock]);
      });

      const req = httpTesting.expectOne('/api/platform-admin/geo-blocks/user/user-1');
      expect(req.request.method).toBe('GET');
      req.flush([mockGeoBlock]);
    });

    it('should return empty array when no blocks', () => {
      service.getGeoBlocks('user-1').subscribe((blocks) => {
        expect(blocks).toEqual([]);
      });

      const req = httpTesting.expectOne('/api/platform-admin/geo-blocks/user/user-1');
      req.flush([]);
    });
  });

  describe('createGeoBlock', () => {
    it('should POST to /api/platform-admin/geo-blocks/by-user', () => {
      const dto: CreateGeoBlockDto = {
        userId: 'user-1',
        level: 'Country',
        code: 'CN',
      };

      service.createGeoBlock(dto).subscribe((block) => {
        expect(block).toEqual(mockGeoBlock);
      });

      const req = httpTesting.expectOne('/api/platform-admin/geo-blocks/by-user');
      expect(req.request.method).toBe('POST');
      expect(req.request.body).toEqual(dto);
      req.flush(mockGeoBlock);
    });
  });

  describe('deleteGeoBlock', () => {
    it('should DELETE /api/platform-admin/geo-blocks/:id', () => {
      service.deleteGeoBlock('block-1').subscribe();

      const req = httpTesting.expectOne('/api/platform-admin/geo-blocks/block-1');
      expect(req.request.method).toBe('DELETE');
      req.flush(null);
    });
  });

  describe('getAdminServers', () => {
    const paramsOf = (url: string, ...keys: string[]) => {
      const req = httpTesting.expectOne((r) => r.url === url);
      expect(req.request.method).toBe('GET');
      const p = req.request.params;
      req.flush([]);
      return Object.fromEntries(keys.map((k) => [k, p.get(k)])) as Record<string, string | null>;
    };
    const url = '/api/platform-admin/servers';
    const KEYS = ['ownerId', 'clusterId', 'sort', 'order'];

    it('sends no query params without arguments (existing callers unchanged)', () => {
      service.getAdminServers().subscribe();

      const req = httpTesting.expectOne(url);
      expect(req.request.params.keys()).toEqual([]);
      req.flush([]);
    });

    it('keeps the ownerId and clusterId filters', () => {
      service.getAdminServers('o1', 'c1').subscribe();

      expect(paramsOf(url, ...KEYS)).toEqual({
        ownerId: 'o1', clusterId: 'c1', sort: null, order: null,
      });
    });

    it('sends sort and order exactly as given', () => {
      service.getAdminServers(undefined, undefined, 'customer', 'desc').subscribe();

      expect(paramsOf(url, ...KEYS)).toEqual({
        ownerId: null, clusterId: null, sort: 'customer', order: 'desc',
      });
    });

    it('sends the filters together with a sort', () => {
      service.getAdminServers('o1', 'c1', 'cluster', 'asc').subscribe();

      expect(paramsOf(url, ...KEYS)).toEqual({
        ownerId: 'o1', clusterId: 'c1', sort: 'cluster', order: 'asc',
      });
    });
  });
});
