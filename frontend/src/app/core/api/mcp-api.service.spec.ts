import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { McpApiService } from './mcp-api.service';
import { McpServerSettings, McpTokenCreated } from '../models/mcp.model';

/**
 * VEZHA-25 A6: the seven routes of the MCP administration, as `swagger.json` and
 * rust-backend/TESTING.md (slice A4, "The REST contract") spell them: method, path, body.
 */
describe('McpApiService', () => {
  let service: McpApiService;
  let http: HttpTestingController;

  const CID = '11111111-1111-4111-8111-111111111111';
  const SID = '22222222-2222-4222-8222-222222222222';
  const TID = '33333333-3333-4333-8333-333333333333';

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [provideZonelessChangeDetection(), provideHttpClient(), provideHttpClientTesting()],
    });
    service = TestBed.inject(McpApiService);
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => http.verify());

  it('lists the tokens of a cluster: GET /api/clusters/{cid}/mcp/tokens', () => {
    let got: unknown;
    service.listTokens(CID).subscribe((l) => (got = l));
    const req = http.expectOne(`/api/clusters/${CID}/mcp/tokens`);
    expect(req.request.method).toBe('GET');
    req.flush({ tokens: [], activeCount: 0, limit: 20 });
    expect(got).toEqual({ tokens: [], activeCount: 0, limit: 20 });
  });

  it('mints a token: POST /api/clusters/{cid}/mcp/tokens with the contract body', () => {
    const created: McpTokenCreated = {
      id: TID,
      name: 'ci',
      token: 'vzm_' + 'a'.repeat(49),
      prefix: 'vzm_aaaaaa',
      level: 'read',
      serverIds: [SID],
      expiresAt: '2030-01-01T00:00:00Z',
      expiresInSeconds: 604800,
    };
    let got: McpTokenCreated | undefined;
    service
      .createToken(CID, { name: 'ci', serverIds: [SID], level: 'read', expiresInSeconds: 604800 })
      .subscribe((c) => (got = c));
    const req = http.expectOne(`/api/clusters/${CID}/mcp/tokens`);
    expect(req.request.method).toBe('POST');
    expect(req.request.body).toEqual({
      name: 'ci',
      serverIds: [SID],
      level: 'read',
      expiresInSeconds: 604800,
    });
    req.flush(created);
    expect(got).toEqual(created);
  });

  it('revokes one token: DELETE /api/clusters/{cid}/mcp/tokens/{tid}', () => {
    let done = false;
    service.revokeToken(CID, TID).subscribe(() => (done = true));
    const req = http.expectOne(`/api/clusters/${CID}/mcp/tokens/${TID}`);
    expect(req.request.method).toBe('DELETE');
    req.flush(null, { status: 204, statusText: 'No Content' });
    expect(done).toBe(true);
  });

  it('revokes all: POST /api/clusters/{cid}/mcp/revoke-all', () => {
    let got: unknown;
    service.revokeAll(CID).subscribe((r) => (got = r));
    const req = http.expectOne(`/api/clusters/${CID}/mcp/revoke-all`);
    expect(req.request.method).toBe('POST');
    req.flush({ revoked: 3 });
    expect(got).toEqual({ revoked: 3 });
  });

  it('reads the settings of a server: GET /api/clusters/{cid}/servers/{sid}/mcp', () => {
    const s = { serverId: SID, mode: 'off', roots: [] } as unknown as McpServerSettings;
    let got: unknown;
    service.getServerSettings(CID, SID).subscribe((r) => (got = r));
    const req = http.expectOne(`/api/clusters/${CID}/servers/${SID}/mcp`);
    expect(req.request.method).toBe('GET');
    req.flush(s);
    expect(got).toEqual(s);
  });

  it('writes the settings of a server: PUT /api/clusters/{cid}/servers/{sid}/mcp', () => {
    service.putServerSettings(CID, SID, { mode: 'read', roots: ['/srv'] }).subscribe();
    const req = http.expectOne(`/api/clusters/${CID}/servers/${SID}/mcp`);
    expect(req.request.method).toBe('PUT');
    expect(req.request.body).toEqual({ mode: 'read', roots: ['/srv'] });
    req.flush({});
  });

  it('probes the agent: GET /api/clusters/{cid}/servers/{sid}/mcp/probe', () => {
    service.probe(CID, SID).subscribe();
    const req = http.expectOne(`/api/clusters/${CID}/servers/${SID}/mcp/probe`);
    expect(req.request.method).toBe('GET');
    req.flush({});
  });

  it('puts an id into the path escaped (a value that is no uuid never changes the route)', () => {
    service.getServerSettings(CID, '../x?y=1').subscribe();
    const req = http.expectOne((r) => r.url.startsWith(`/api/clusters/${CID}/servers/`));
    expect(req.request.url).toBe(`/api/clusters/${CID}/servers/..%2Fx%3Fy%3D1/mcp`);
    req.flush({});
  });

  it('never puts the secret of a mint in a URL, a query or a header of the request', () => {
    service.createToken(CID, { name: 'n', serverIds: [SID] }).subscribe();
    const req = http.expectOne(`/api/clusters/${CID}/mcp/tokens`);
    expect(req.request.urlWithParams).not.toContain('vzm_');
    expect(req.request.headers.keys().length).toBe(0);
    req.flush({ token: 'vzm_x' });
  });
});
