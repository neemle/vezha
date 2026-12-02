import { TestBed } from '@angular/core/testing';
import { HttpErrorResponse, provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ClusterChannelService } from './cluster-channel.service';
import {
  ChannelDelivery,
  ChannelTestResult,
  ClusterChannel,
} from '../models/notification-channel.model';

/**
 * VEZHA-208 S7c: the typed client against the route contract of rust-backend/TESTING.md
 * `## VEZHA-208 S7b-2` section 5 (paths, methods, bodies, query strings), over
 * HttpTestingController. Nothing here talks to a real backend.
 */
describe('ClusterChannelService (route contract of S7b-2)', () => {
  let service: ClusterChannelService;
  let http: HttpTestingController;
  const CLUSTER = '11111111-1111-4111-8111-111111111111';
  const CHANNEL = '22222222-2222-4222-8222-222222222222';
  const BASE = `/api/clusters/${CLUSTER}/notification-channels`;

  const channel: ClusterChannel = {
    id: CHANNEL,
    clusterId: CLUSTER,
    kind: 'slack',
    displayName: 'ops',
    config: { url: '********' },
    enabled: true,
    minSeverity: 'warning',
    retry: { maxAttempts: 5, backoffSeconds: 30 },
    createdBy: 'u1',
    updatedBy: null,
    createdAt: '2030-01-01T00:00:00Z',
    updatedAt: null,
    version: 1,
  };

  beforeEach(() => {
    TestBed.configureTestingModule({ providers: [provideHttpClient(), provideHttpClientTesting()] });
    service = TestBed.inject(ClusterChannelService);
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => http.verify());

  it('GET list: the channels of the cluster', () => {
    let got: ClusterChannel[] = [];
    service.list(CLUSTER).subscribe((r) => (got = r));
    const req = http.expectOne(BASE);
    expect(req.request.method).toBe('GET');
    req.flush([channel]);
    expect(got).toEqual([channel]);
  });

  it('GET one: the channel through its cluster', () => {
    service.get(CLUSTER, CHANNEL).subscribe();
    const req = http.expectOne(`${BASE}/${CHANNEL}`);
    expect(req.request.method).toBe('GET');
    req.flush(channel);
  });

  it('POST create: the body is exactly what the form built, and carries no id', () => {
    const dto = {
      kind: 'ntfy',
      config: { topic: 'alerts', server: 'https://ntfy.example.org' },
      displayName: 'phone',
      enabled: true,
      minSeverity: 'critical' as const,
      retry: { maxAttempts: 3, backoffSeconds: 60 },
    };
    service.create(CLUSTER, dto).subscribe();
    const req = http.expectOne(BASE);
    expect(req.request.method).toBe('POST');
    expect(req.request.body).toEqual(dto);
    expect(Object.keys(req.request.body as object)).not.toContain('id');
    req.flush(channel, { status: 201, statusText: 'Created' });
  });

  it('PUT update: carries expectedVersion and the config', () => {
    const dto = { expectedVersion: 7, config: { url: 'https://hooks.slack.com/services/a/b/c' }, displayName: null };
    service.update(CLUSTER, CHANNEL, dto).subscribe();
    const req = http.expectOne(`${BASE}/${CHANNEL}`);
    expect(req.request.method).toBe('PUT');
    expect(req.request.body).toEqual(dto);
    req.flush({ ...channel, version: 8 });
  });

  it('DELETE: 204 with no body', () => {
    let done = false;
    service.delete(CLUSTER, CHANNEL).subscribe(() => (done = true));
    const req = http.expectOne(`${BASE}/${CHANNEL}`);
    expect(req.request.method).toBe('DELETE');
    req.flush(null, { status: 204, statusText: 'No Content' });
    expect(done).toBe(true);
  });

  it('POST test: no body, and the destination\'s refusal is data, not an error', () => {
    const result: ChannelTestResult = {
      delivered: false,
      outcome: 'rejected',
      errorText: 'invalid_token',
      httpStatusClass: 4,
      latencyMs: 120,
      logged: true,
    };
    let got: ChannelTestResult | null = null;
    let failed = false;
    service.test(CLUSTER, CHANNEL).subscribe({ next: (r) => (got = r), error: () => (failed = true) });
    const req = http.expectOne(`${BASE}/${CHANNEL}/test`);
    expect(req.request.method).toBe('POST');
    expect(req.request.body).toBeNull();
    req.flush(result);
    expect(failed).toBe(false);
    expect(got).toEqual(result);
  });

  describe('GET deliveries', () => {
    const row: ChannelDelivery = {
      id: 9,
      channelId: CHANNEL,
      messageId: 'm',
      dedupeKey: 'k',
      severity: 'critical',
      origin: 'test',
      attempt: 1,
      outcome: 'delivered',
      retryable: false,
      latencyMs: 10,
      createdAt: '2030-01-01T00:00:00Z',
    };

    it('sends no query by default (the server default of 50 applies)', () => {
      service.deliveries(CLUSTER, CHANNEL).subscribe();
      const req = http.expectOne(`${BASE}/${CHANNEL}/deliveries`);
      expect(req.request.method).toBe('GET');
      expect(req.request.params.keys()).toEqual([]);
      req.flush([row]);
    });

    it('sends limit and beforeId when they are in range (the next page is the id of the last row)', () => {
      service.deliveries(CLUSTER, CHANNEL, { limit: 25, beforeId: 9 }).subscribe();
      const req = http.expectOne((r) => r.url === `${BASE}/${CHANNEL}/deliveries`);
      expect(req.request.params.get('limit')).toBe('25');
      expect(req.request.params.get('beforeId')).toBe('9');
      req.flush([]);
    });

    it('accepts the bounds of the contract: limit 1 and 200', () => {
      service.deliveries(CLUSTER, CHANNEL, { limit: 1 }).subscribe();
      service.deliveries(CLUSTER, CHANNEL, { limit: 200 }).subscribe();
      const reqs = http.match((r) => r.url === `${BASE}/${CHANNEL}/deliveries`);
      expect(reqs.map((r) => r.request.params.get('limit'))).toEqual(['1', '200']);
      reqs.forEach((r) => r.flush([]));
    });

    it('never sends a value the server would answer with 400 (limit 0 or 201, beforeId 0, fractions, NaN)', () => {
      const bad = [
        { limit: 0 },
        { limit: 201 },
        { limit: -5 },
        { limit: 2.5 },
        { limit: Number.NaN },
        { beforeId: 0 },
        { beforeId: -1 },
        { beforeId: 1.5 },
        { beforeId: Number.POSITIVE_INFINITY },
      ];
      for (const q of bad) service.deliveries(CLUSTER, CHANNEL, q).subscribe();
      const reqs = http.match((r) => r.url === `${BASE}/${CHANNEL}/deliveries`);
      expect(reqs.length).toBe(bad.length);
      for (const r of reqs) {
        expect(r.request.params.keys(), JSON.stringify(r.request.params)).toEqual([]);
        r.flush([]);
      }
    });
  });

  it('puts the ids in the path escaped (an id with a slash or a dot cannot climb the path)', () => {
    service.get('a/../b', 'c?d').subscribe();
    const req = http.expectOne((r) => r.url.startsWith('/api/clusters/'));
    expect(req.request.url).toBe('/api/clusters/a%2F..%2Fb/notification-channels/c%3Fd');
    req.flush(channel);
  });

  it('escapes the ids in EVERY route that carries one: get, update, delete, test and deliveries (S7c QA: the plant on delete survived)', () => {
    const ESC = '/api/clusters/a%2F..%2Fb/notification-channels/c%3Fd%23e';
    const dto = { expectedVersion: 1, config: {}, displayName: null };
    const cases: [string, string, () => void][] = [
      ['get', ESC, () => service.get('a/../b', 'c?d#e').subscribe()],
      ['update', ESC, () => service.update('a/../b', 'c?d#e', dto).subscribe()],
      ['delete', ESC, () => service.delete('a/../b', 'c?d#e').subscribe()],
      ['test', `${ESC}/test`, () => service.test('a/../b', 'c?d#e').subscribe()],
      ['deliveries', `${ESC}/deliveries`, () => service.deliveries('a/../b', 'c?d#e').subscribe()],
    ];
    for (const [name, url, call] of cases) {
      call();
      const req = http.expectOne((r) => r.url.startsWith('/api/clusters/'));
      expect(req.request.url, name).toBe(url);
      req.flush(name === 'delete' ? null : name === 'deliveries' ? [] : channel);
    }
    service.list('a/../b').subscribe();
    const list = http.expectOne((r) => r.url.startsWith('/api/clusters/'));
    expect(list.request.url).toBe('/api/clusters/a%2F..%2Fb/notification-channels');
    list.flush([]);
    service.create('a/../b', { kind: 'slack', config: {} }).subscribe();
    const created = http.expectOne((r) => r.url.startsWith('/api/clusters/'));
    expect(created.request.url).toBe('/api/clusters/a%2F..%2Fb/notification-channels');
    created.flush(channel);
  });

  it('leaves the error to the caller: a refusal arrives as an HttpErrorResponse with its body and headers', () => {
    let error: unknown = null;
    service.test(CLUSTER, CHANNEL).subscribe({ error: (e) => (error = e) });
    http.expectOne(`${BASE}/${CHANNEL}/test`).flush(
      { error: 'too many test sends, try again later', code: '0x00110015' },
      { status: 429, statusText: 'Too Many Requests', headers: { 'Retry-After': '17' } },
    );
    expect(error).toBeInstanceOf(HttpErrorResponse);
    const err = error as unknown as HttpErrorResponse;
    expect(err.status).toBe(429);
    expect(err.headers.get('Retry-After')).toBe('17');
    expect((err.error as { code: string }).code).toBe('0x00110015');
  });
});
