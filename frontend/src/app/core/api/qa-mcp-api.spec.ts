import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { McpApiService } from './mcp-api.service';

/**
 * VEZHA-25 A6 QA: the A6 spec proves the path escaping for ONE route (`getServerSettings`); the QA
 * mutant QA21 (`encodeURIComponent(tokenId)` -> `tokenId`) SURVIVED. Every id of every route is
 * escaped here, with values that would change the route if they were not (`/`, `..`, `?`, `#`, `%`).
 */
describe('McpApiService QA: every id is escaped in every route (VEZHA-25 A6)', () => {
  let service: McpApiService;
  let http: HttpTestingController;
  const EVIL = '../x?y=1#z%2F';
  const ESC = encodeURIComponent(EVIL);

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [provideZonelessChangeDetection(), provideHttpClient(), provideHttpClientTesting()],
    });
    service = TestBed.inject(McpApiService);
    http = TestBed.inject(HttpTestingController);
  });
  afterEach(() => http.verify());

  const cases: [string, (s: McpApiService) => void, string, string][] = [
    ['listTokens', (s) => s.listTokens(EVIL).subscribe(), 'GET', `/api/clusters/${ESC}/mcp/tokens`],
    ['createToken', (s) => s.createToken(EVIL, { name: 'n', serverIds: ['a'] }).subscribe(), 'POST', `/api/clusters/${ESC}/mcp/tokens`],
    ['revokeToken (cluster)', (s) => s.revokeToken(EVIL, 't').subscribe(), 'DELETE', `/api/clusters/${ESC}/mcp/tokens/t`],
    ['revokeToken (token)', (s) => s.revokeToken('c', EVIL).subscribe(), 'DELETE', `/api/clusters/c/mcp/tokens/${ESC}`],
    ['revokeAll', (s) => s.revokeAll(EVIL).subscribe(), 'POST', `/api/clusters/${ESC}/mcp/revoke-all`],
    ['getServerSettings (cluster)', (s) => s.getServerSettings(EVIL, 's').subscribe(), 'GET', `/api/clusters/${ESC}/servers/s/mcp`],
    ['getServerSettings (server)', (s) => s.getServerSettings('c', EVIL).subscribe(), 'GET', `/api/clusters/c/servers/${ESC}/mcp`],
    ['putServerSettings (server)', (s) => s.putServerSettings('c', EVIL, { mode: 'off' }).subscribe(), 'PUT', `/api/clusters/c/servers/${ESC}/mcp`],
    ['putServerSettings (cluster)', (s) => s.putServerSettings(EVIL, 's', { mode: 'off' }).subscribe(), 'PUT', `/api/clusters/${ESC}/servers/s/mcp`],
    ['probe (server)', (s) => s.probe('c', EVIL).subscribe(), 'GET', `/api/clusters/c/servers/${ESC}/mcp/probe`],
    ['probe (cluster)', (s) => s.probe(EVIL, 's').subscribe(), 'GET', `/api/clusters/${ESC}/servers/s/mcp/probe`],
  ];

  for (const [name, call, method, url] of cases) {
    it(`QA-A6-25: ${name} escapes the id`, () => {
      call(service);
      const req = http.expectOne((r) => r.method === method && r.url === url);
      req.flush(method === 'DELETE' ? null : {});
    });
  }
});
