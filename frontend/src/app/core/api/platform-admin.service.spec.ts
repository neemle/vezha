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
    effectiveLicenseLevel: 'Level360',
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
});
