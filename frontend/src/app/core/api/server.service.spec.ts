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
    agentVersion: '0.2.0',
    latestAgentVersion: '0.2.0',
    arch: 'x86_64',
    lastIp: '10.0.0.1',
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
    it('should GET /api/clusters/:clusterId/servers', () => {
      service.getByCluster('cluster-1').subscribe((servers) => {
        expect(servers).toEqual([mockServer]);
      });

      const req = httpTesting.expectOne('/api/clusters/cluster-1/servers');
      expect(req.request.method).toBe('GET');
      req.flush([mockServer]);
    });

    it('should return empty array when no servers', () => {
      service.getByCluster('cluster-1').subscribe((servers) => {
        expect(servers).toEqual([]);
      });

      const req = httpTesting.expectOne('/api/clusters/cluster-1/servers');
      req.flush([]);
    });
  });

  describe('getById', () => {
    it('should GET /api/clusters/:clusterId/servers/:id', () => {
      service.getById('cluster-1', 'server-1').subscribe((server) => {
        expect(server).toEqual(mockServer);
      });

      const req = httpTesting.expectOne('/api/clusters/cluster-1/servers/server-1');
      expect(req.request.method).toBe('GET');
      req.flush(mockServer);
    });
  });

  describe('generateJoinOtp', () => {
    it('should POST to /api/clusters/:clusterId/servers/generate-otp', () => {
      service.generateJoinOtp('cluster-1').subscribe((otp) => {
        expect(otp).toEqual(mockOtp);
      });

      const req = httpTesting.expectOne('/api/clusters/cluster-1/servers/generate-otp');
      expect(req.request.method).toBe('POST');
      expect(req.request.body).toEqual({});
      req.flush(mockOtp);
    });
  });

  describe('generateReconnectOtp', () => {
    it('should POST to /api/clusters/:clusterId/servers/:serverId/reconnect-otp', () => {
      service.generateReconnectOtp('cluster-1', 'server-1').subscribe((otp) => {
        expect(otp).toEqual(mockOtp);
      });

      const req = httpTesting.expectOne('/api/clusters/cluster-1/servers/server-1/reconnect-otp');
      expect(req.request.method).toBe('POST');
      expect(req.request.body).toEqual({});
      req.flush(mockOtp);
    });
  });
});
