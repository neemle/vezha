import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ServerService } from './server.service';
import { Server, OtpResponse } from '../models/server.model';

describe('ServerService', () => {
  let service: ServerService;
  let httpTesting: HttpTestingController;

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
    effectiveLicenseLevel: 'Level360',
    alias: null,
  };

  const mockOtp: OtpResponse = {
    otp: '123456',
    expiresAt: '2024-01-01T01:00:00Z',
    serverId: null,
  };

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideHttpClient(),
        provideHttpClientTesting(),
      ],
    });

    service = TestBed.inject(ServerService);
    httpTesting = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    httpTesting.verify();
  });

  it('should create an instance', () => {
    expect(service).toBeTruthy();
  });

  describe('getByCluster', () => {
    it('should GET /api/servers/cluster/:clusterId', () => {
      service.getByCluster('cluster-1').subscribe((servers) => {
        expect(servers).toEqual([mockServer]);
      });

      const req = httpTesting.expectOne('/api/servers/cluster/cluster-1');
      expect(req.request.method).toBe('GET');
      req.flush([mockServer]);
    });

    it('should return empty array when no servers', () => {
      service.getByCluster('cluster-1').subscribe((servers) => {
        expect(servers).toEqual([]);
      });

      const req = httpTesting.expectOne('/api/servers/cluster/cluster-1');
      req.flush([]);
    });
  });

  describe('getById', () => {
    it('should GET /api/servers/:id', () => {
      service.getById('server-1').subscribe((server) => {
        expect(server).toEqual(mockServer);
      });

      const req = httpTesting.expectOne('/api/servers/server-1');
      expect(req.request.method).toBe('GET');
      req.flush(mockServer);
    });
  });

  describe('generateJoinOtp', () => {
    it('should POST to /api/servers/:clusterId/generate-otp', () => {
      service.generateJoinOtp('cluster-1').subscribe((otp) => {
        expect(otp).toEqual(mockOtp);
      });

      const req = httpTesting.expectOne('/api/servers/cluster-1/generate-otp');
      expect(req.request.method).toBe('POST');
      expect(req.request.body).toEqual({});
      req.flush(mockOtp);
    });
  });

  describe('generateReconnectOtp', () => {
    it('should POST to /api/servers/:serverId/reconnect-otp', () => {
      service.generateReconnectOtp('server-1').subscribe((otp) => {
        expect(otp).toEqual(mockOtp);
      });

      const req = httpTesting.expectOne('/api/servers/server-1/reconnect-otp');
      expect(req.request.method).toBe('POST');
      expect(req.request.body).toEqual({});
      req.flush(mockOtp);
    });
  });
});
