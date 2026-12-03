import { TestBed } from '@angular/core/testing';
import { HttpErrorResponse, provideHttpClient } from '@angular/common/http';
import { HttpTestingController, TestRequest, provideHttpClientTesting } from '@angular/common/http/testing';
import { ChannelCatalogUnusableError, ClusterChannelService } from './cluster-channel.service';
import { ChannelCatalog } from '../models/channel-kind-catalog';
import {
  CONTRACT_S7D1_NEVER_HOLDS,
  CONTRACT_S7D1_ROUTES,
  CONTRACT_S7D1_SECRET_STORAGE,
} from '../models/channel-kind-contract.testing';
import {
  ChannelDelivery,
  ChannelTestResult,
  ClusterChannel,
  DELIVERIES_MAX_LIMIT,
} from '../models/notification-channel.model';
import { TEST_CATALOG, catalogWire } from '../../features/notification-channels/testing/channel-fixtures.testing';

/**
 * VEZHA-208 S7c / S7c-2: the typed client against the route contracts of rust-backend/TESTING.md
 * `## VEZHA-208 S7b-2` section 5 and `## VEZHA-208 S7d-1` section 2 (paths, methods, bodies, query strings),
 * over HttpTestingController. Nothing here talks to a real backend.
 *
 * Planted failures (each turns a case red): send `beforeId` instead of `before`, send both cursors, let `limit` 201
 * through, put the channel id in the path of the history, forget to escape the cluster id of the catalog route, return an
 * empty catalog for an unreadable answer.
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

  describe('GET catalog (S7d-1)', () => {
    const URL = `/api/clusters/${CLUSTER}/notification-channel-kinds`;

    it('reads the kinds, the limits and the cipher fact, decoded, from the catalog route of the cluster', () => {
      let got: ChannelCatalog | null = null;
      service.catalog(CLUSTER).subscribe((c) => (got = c));
      const req = http.expectOne(URL);
      expect(req.request.method).toBe('GET');
      expect(req.request.params.keys()).toEqual([]);
      expect(req.request.body).toBeNull();
      req.flush(catalogWire());
      expect(got).toEqual(TEST_CATALOG);
      expect(got!.kinds.length).toBe(14);
    });

    it('is an error, not an empty catalog, when the 200 answer cannot be read (a form is never drawn from half a catalog)', () => {
      for (const body of [null, {}, [], 'x', { catalogVersion: 1 }, { ...catalogWire(), kinds: [] }]) {
        let error: unknown = null;
        let value: unknown = null;
        service.catalog(CLUSTER).subscribe({ next: (c) => (value = c), error: (e) => (error = e) });
        http.expectOne(URL).flush(body);
        expect(value, JSON.stringify(body)).toBeNull();
        expect(error, JSON.stringify(body)).toBeInstanceOf(ChannelCatalogUnusableError);
      }
    });

    it('leaves a refusal to the caller (a 403 below Manager, a 404, a 503) as an HttpErrorResponse', () => {
      for (const status of [403, 404, 503]) {
        let error: unknown = null;
        service.catalog(CLUSTER).subscribe({ error: (e) => (error = e) });
        http.expectOne(URL).flush({ error: 'x', code: '0x00110002' }, { status, statusText: 'x' });
        expect(error).toBeInstanceOf(HttpErrorResponse);
        expect((error as HttpErrorResponse).status).toBe(status);
      }
    });

    it('escapes the cluster id in the path', () => {
      service.catalog('a/../b').subscribe();
      const req = http.expectOne((r) => r.url.startsWith('/api/clusters/'));
      expect(req.request.url).toBe('/api/clusters/a%2F..%2Fb/notification-channel-kinds');
      req.flush(catalogWire());
    });
  });

  describe('the list answer (S7d-1)', () => {
    it('carries lastDelivery: null when nothing was sent, else the summary, and the service passes it as it is', () => {
      const last = { at: '2030-01-02T10:00:00Z', outcome: 'rejected', severity: 'critical', origin: 'test' as const, latencyMs: 87, httpClass: 4 };
      let got: ClusterChannel[] = [];
      service.list(CLUSTER).subscribe((r) => (got = r));
      http.expectOne(BASE).flush([
        { ...channel, lastDelivery: null },
        { ...channel, id: 'c2', lastDelivery: last },
      ]);
      expect(got[0].lastDelivery).toBeNull();
      expect(got[1].lastDelivery).toEqual(last);
    });
  });

  describe('GET deliveries: the history of the whole cluster (S7d-1)', () => {
    const URL = `/api/clusters/${CLUSTER}/notification-deliveries`;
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
    const sent = (): TestRequest[] => http.match((r) => r.url === URL);

    it('sends no query by default (the server default of 50, every channel, the newest page)', () => {
      service.deliveries(CLUSTER).subscribe();
      const req = http.expectOne(URL);
      expect(req.request.method).toBe('GET');
      expect(req.request.params.keys()).toEqual([]);
      req.flush([row]);
    });

    it('is not the per-channel route (no channel id in the path)', () => {
      service.deliveries(CLUSTER, { channel: CHANNEL }).subscribe();
      const req = http.expectOne((r) => r.url.includes('/deliveries') || r.url.includes('notification-deliveries'));
      expect(req.request.url).toBe(URL);
      expect(req.request.url).not.toContain(CHANNEL);
      expect(req.request.params.get('channel')).toBe(CHANNEL);
      req.flush([]);
    });

    it('sends channel, limit and before (Older: the id of the last row of the page)', () => {
      service.deliveries(CLUSTER, { channel: CHANNEL, limit: 25, before: 9 }).subscribe();
      const req = http.expectOne((r) => r.url === URL);
      expect(req.request.params.get('channel')).toBe(CHANNEL);
      expect(req.request.params.get('limit')).toBe('25');
      expect(req.request.params.get('before')).toBe('9');
      expect(req.request.params.has('after')).toBe(false);
      expect(req.request.params.has('beforeId')).toBe(false);
      req.flush([]);
    });

    it('sends after (Newer: the id of the first row of the page), and after=0 is the oldest page', () => {
      service.deliveries(CLUSTER, { after: 41 }).subscribe();
      service.deliveries(CLUSTER, { after: 0 }).subscribe();
      const reqs = sent();
      expect(reqs.map((r) => r.request.params.get('after'))).toEqual(['41', '0']);
      expect(reqs.every((r) => !r.request.params.has('before'))).toBe(true);
      reqs.forEach((r) => r.flush([]));
    });

    it('never sends before and after together (the server answers 400): before wins', () => {
      service.deliveries(CLUSTER, { before: 9, after: 3 }).subscribe();
      service.deliveries(CLUSTER, { before: 0, after: 3 }).subscribe();
      const [both, invalidBefore] = sent();
      expect(both.request.params.get('before')).toBe('9');
      expect(both.request.params.has('after')).toBe(false);
      // a before that is not sent (0) leaves the valid after
      expect(invalidBefore.request.params.has('before')).toBe(false);
      expect(invalidBefore.request.params.get('after')).toBe('3');
      both.flush([]);
      invalidBefore.flush([]);
    });

    it('accepts the bounds of the contract: limit 1 and 200', () => {
      service.deliveries(CLUSTER, { limit: 1 }).subscribe();
      service.deliveries(CLUSTER, { limit: 200 }).subscribe();
      const reqs = sent();
      expect(reqs.map((r) => r.request.params.get('limit'))).toEqual(['1', '200']);
      reqs.forEach((r) => r.flush([]));
    });

    it('never sends a value the server would answer with 400 (limit 0 or 201, before 0, after -1, fractions, NaN, an empty channel)', () => {
      const bad = [
        { limit: 0 },
        { limit: 201 },
        { limit: -5 },
        { limit: 2.5 },
        { limit: Number.NaN },
        { before: 0 },
        { before: -1 },
        { before: 1.5 },
        { before: Number.POSITIVE_INFINITY },
        { after: -1 },
        { after: 0.5 },
        { after: Number.NaN },
        { channel: '' },
      ];
      for (const q of bad) service.deliveries(CLUSTER, q).subscribe();
      const reqs = sent();
      expect(reqs.length).toBe(bad.length);
      for (const r of reqs) {
        expect(r.request.params.keys(), JSON.stringify(r.request.params)).toEqual([]);
        r.flush([]);
      }
    });

    it('sends each parameter at most once (the server refuses a repeated one)', () => {
      service.deliveries(CLUSTER, { channel: CHANNEL, limit: 50, before: 7 }).subscribe();
      const req = http.expectOne((r) => r.url === URL);
      for (const key of req.request.params.keys()) expect(req.request.params.getAll(key)!.length, key).toBe(1);
      req.flush([]);
    });

    it('puts a channel id that is not a plain id into the query encoded, never into the path', () => {
      service.deliveries(CLUSTER, { channel: 'c?d#e&after=1' }).subscribe();
      const req = http.expectOne((r) => r.url === URL);
      expect(req.request.urlWithParams).toBe(`${URL}?channel=c?d%23e%26after=1`);
      expect(req.request.params.has('after')).toBe(false);
      req.flush([]);
    });
  });

  describe('the routes of S7d-1 are the ones the contract names (literal copy of the contract rows)', () => {
    it('names the three routes the service calls', () => {
      const rows = CONTRACT_S7D1_ROUTES.join('\n');
      expect(rows).toContain('`GET /api/clusters/{cluster}/notification-channels`');
      expect(rows).toContain('`GET /api/clusters/{cluster}/notification-deliveries?channel=&before=&after=&limit=`');
      expect(rows).toContain('`GET /api/clusters/{cluster}/notification-channel-kinds`');
    });

    it('names exactly the query parameters the service can send', () => {
      const row = CONTRACT_S7D1_ROUTES.find((r) => r.includes('notification-deliveries'))!;
      const named = /\?([a-z=&]+)`/.exec(row)![1].split('&').map((p) => p.replace('=', ''));
      service.deliveries(CLUSTER, { channel: 'c', limit: 5, before: 3 }).subscribe();
      service.deliveries(CLUSTER, { after: 3 }).subscribe();
      const sentKeys = new Set(http.match((r) => r.url.includes('notification-deliveries')).flatMap((r) => {
        const keys = r.request.params.keys();
        r.flush([]);
        return keys;
      }));
      expect([...sentKeys].sort()).toEqual([...named].sort());
    });

    it('states the bounds the service enforces: 1..200, at most once, digits only, never both cursors', () => {
      const row = CONTRACT_S7D1_ROUTES.find((r) => r.includes('notification-deliveries'))!;
      expect(row).toContain('`limit` 1..200 (50)');
      expect(row).toContain('never both');
      expect(row).toContain('`0` is the oldest page');
      expect(row).toContain('Every parameter at most once, digits only');
      expect(row).toContain('0x00110012');
      expect(DELIVERIES_MAX_LIMIT).toBe(200);
    });

    it('states the list item the page reads: lastDelivery null or {at, outcome, severity, origin, latencyMs, httpClass}', () => {
      const row = CONTRACT_S7D1_ROUTES.find((r) => r.includes('notification-channels`'))!;
      expect(row).toContain('`lastDelivery`, `null` when nothing was ever sent through the channel');
      expect(row).toContain('{at, outcome, severity, origin ("alert"\\|"test"), latencyMs, httpClass}');
      expect(row).toContain('Never an error text, a dedupe key, an actor or a notification id');
    });

    it('states the catalog answer: who may read it and that it never holds a secret', () => {
      const row = CONTRACT_S7D1_ROUTES.find((r) => r.includes('notification-channel-kinds'))!;
      expect(row).toContain('`{catalogVersion, secretStorage: {available}, limits {');
      expect(row).toContain('`If-None-Match`');
      expect(CONTRACT_S7D1_SECRET_STORAGE).toContain('`false` means a create or update that carries a secret field answers 503 `0x00110017`');
      expect(CONTRACT_S7D1_SECRET_STORAGE).toContain('BEFORE the first save');
      expect(CONTRACT_S7D1_NEVER_HOLDS).toContain('a secret value');
      expect(CONTRACT_S7D1_NEVER_HOLDS).toContain('the default of a secret field');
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
      ['deliveries', '/api/clusters/a%2F..%2Fb/notification-deliveries', () => service.deliveries('a/../b').subscribe()],
      ['catalog', '/api/clusters/a%2F..%2Fb/notification-channel-kinds', () => service.catalog('a/../b').subscribe()],
    ];
    for (const [name, url, call] of cases) {
      call();
      const req = http.expectOne((r) => r.url.startsWith('/api/clusters/'));
      expect(req.request.url, name).toBe(url);
      req.flush(name === 'delete' ? null : name === 'deliveries' ? [] : name === 'catalog' ? catalogWire() : channel);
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
