import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { AuthService } from './auth.service';

/**
 * VEZHA-23 frontend fix batch, independent QA: the credential leftovers the batch did not touch.
 *
 * Findings (details and severity in TESTING.md, "VEZHA-23 fix batch (frontend) QA (independent)"):
 *
 *  F-H1 (FIXED in QA-fix batch 2) `historical-view.component.ts` used to open its EventSource with a
 *       `token` query parameter from `AuthService.getAccessToken()` (always null on a cookie
 *       session: the view never connected; the backend ignores `?token=` and reads the auth cookie).
 *       Now every EventSource sends `withCredentials: true` and no source puts a `token` in a URL;
 *       the scan below has no exception left.
 *  F-H2 (FIXED) `vezha_refresh_token` and `vezha_id_token` are purged at startup like
 *       `vezha_access_token`, and `authGuard` no longer branches on a client-side refresh token.
 */

interface NodeFs {
  readdirSync(path: string, options: { withFileTypes: true }): { name: string; isDirectory(): boolean }[];
  readFileSync(path: string, encoding: 'utf8'): string;
}

function cwd(): string {
  return (globalThis as unknown as { process: { cwd(): string } }).process.cwd();
}

async function loadFs(): Promise<NodeFs> {
  return (await import(/* @vite-ignore */ ['node', 'fs'].join(':'))) as NodeFs;
}

function sourcesUnder(fs: NodeFs, dir: string, out: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = `${dir}/${entry.name}`;
    if (entry.isDirectory()) sourcesUnder(fs, full, out);
    else if (/\.ts$/.test(entry.name) && !/\.spec\.ts$/.test(entry.name)) out.push(full);
  }
  return out;
}

function code(text: string): string {
  return text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');
}

/** What is wrong with the streams a source opens: an EventSource without `withCredentials: true`, or a `token` in a URL. */
function streamProblems(text: string): string[] {
  const t = code(text);
  const out: string[] = [];
  for (const m of t.matchAll(/new\s+EventSource\s*\(([^)]*)\)/g)) {
    if (!/withCredentials\s*:\s*true/.test(m[1])) out.push('EventSource without withCredentials: true');
  }
  if (/URLSearchParams\s*\(\s*\{[^}]*\btoken\b/.test(t) || /[?&]token=/.test(t.replace(/`[^`]*\?token=`/g, ''))) {
    out.push('a token in a URL query string');
  }
  return out;
}


describe('VEZHA-23 frontend QA: streams and leftover credentials', () => {
  // F-H1 (flipped): the known historical-view defect is fixed, so the expected list is empty.
  // Planted failures: `new EventSource(url)` or `token` in the URLSearchParams of the historical view.
  it('every EventSource sends credentials and no source puts a token in a URL (F-H1, no exception left)', async () => {
    const fs = await loadFs();
    const src = `${cwd()}/src`;
    const found: Record<string, string[]> = {};
    let eventSources = 0;
    for (const file of sourcesUnder(fs, src)) {
      const text = fs.readFileSync(file, 'utf8');
      eventSources += [...code(text).matchAll(/new\s+EventSource\s*\(/g)].length;
      const problems = streamProblems(text);
      if (problems.length > 0) found[file.slice(src.length + 1)] = problems;
    }
    expect(eventSources).toBeGreaterThanOrEqual(7); // the scan saw the streams it is about
    expect(found).toEqual({});
  }, 30000);

  it('the stream scan flags an EventSource without credentials and a token in a URL, and accepts the cookie form', () => {
    expect(streamProblems("new EventSource(url);")).toEqual(['EventSource without withCredentials: true']);
    expect(streamProblems("new EventSource(url, { withCredentials: false });")).not.toEqual([]);
    expect(streamProblems("const p = new URLSearchParams({ a: '1', token });")).toEqual(['a token in a URL query string']);
    expect(streamProblems("const u = `/x?token=${t}`;")).toEqual(['a token in a URL query string']);
    expect(streamProblems("const u = `/x?a=1&token=${t}`;")).toEqual(['a token in a URL query string']);
    expect(streamProblems("new EventSource(url, { withCredentials: true });")).toEqual([]);
    expect(streamProblems("// new EventSource(url);\nnew EventSource(u, { withCredentials: true });")).toEqual([]);
  });

  describe('AuthService startup (F-H2)', () => {
    beforeEach(() => {
      localStorage.clear();
      TestBed.configureTestingModule({
        providers: [provideZonelessChangeDetection(), provideHttpClient(), provideHttpClientTesting()],
      });
    });
    afterEach(() => {
      TestBed.inject(HttpTestingController).verify();
      localStorage.clear();
    });

    // F-H2 (flipped): all three legacy credentials are purged at startup, and no accessor reads them.
    it('purges the access token, the refresh token and the id token at startup', () => {
      localStorage.setItem('vezha_access_token', 'leftover-access');
      localStorage.setItem('vezha_refresh_token', 'leftover-refresh');
      localStorage.setItem('vezha_id_token', 'leftover-id');
      const auth = TestBed.inject(AuthService);
      expect(localStorage.getItem('vezha_access_token')).toBeNull();
      expect(localStorage.getItem('vezha_refresh_token')).toBeNull();
      expect(localStorage.getItem('vezha_id_token')).toBeNull();
      expect((auth as unknown as Record<string, unknown>)['getRefreshToken']).toBeUndefined();
      expect((auth as unknown as Record<string, unknown>)['getAccessToken']).toBeUndefined();
    });

    it('a leftover refresh token or id token is not a session indicator: no /me request on startup', () => {
      localStorage.setItem('vezha_refresh_token', 'leftover-refresh');
      localStorage.setItem('vezha_id_token', 'leftover-id');
      TestBed.inject(AuthService);
      TestBed.inject(HttpTestingController).expectNone('/api/auth/me');
    });
  });
});
