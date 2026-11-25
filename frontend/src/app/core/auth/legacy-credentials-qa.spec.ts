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
 *  F-H1 `historical-view.component.ts` opens its EventSource with a `token` query parameter taken
 *       from `AuthService.getAccessToken()`, which is the localStorage key the batch purges and
 *       nothing writes, so it is always null on a cookie session: the Historical view answers
 *       "Not authenticated" and never connects. The backend ignores `?token=` (VEZHA-22 D) and reads
 *       the auth cookie. This spec PINS the current behaviour and the scan below lists the one
 *       EventSource without `withCredentials`; fixing the component turns both red on purpose
 *       (remove the entry of KNOWN_DEFECT and flip the pinned expectation).
 *  F-H2 `vezha_refresh_token` and `vezha_id_token` are cleared at logout but not purged at startup
 *       (only `vezha_access_token` is); `authGuard` still branches on the former.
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

/** The known defect (F-H1): remove the entry when `historical-view` is fixed. */
const KNOWN_DEFECT: Record<string, string[]> = {
  'app/features/historical-view/historical-view.component.ts': [
    'EventSource without withCredentials: true',
    'a token in a URL query string',
  ],
};

describe('VEZHA-23 frontend QA: streams and leftover credentials', () => {
  it('every EventSource sends credentials and no source puts a token in a URL: except the known historical-view defect (F-H1)', async () => {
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
    expect(found).toEqual(KNOWN_DEFECT);
  }, 20000);

  it('the stream scan flags an EventSource without credentials and a token in a URL, and accepts the cookie form', () => {
    expect(streamProblems("new EventSource(url);")).toEqual(['EventSource without withCredentials: true']);
    expect(streamProblems("new EventSource(url, { withCredentials: false });")).not.toEqual([]);
    expect(streamProblems("const p = new URLSearchParams({ a: '1', token });")).toEqual(['a token in a URL query string']);
    expect(streamProblems("const u = `/x?token=${t}`;")).toEqual(['a token in a URL query string']);
    expect(streamProblems("const u = `/x?a=1&token=${t}`;")).toEqual(['a token in a URL query string']);
    expect(streamProblems("new EventSource(url, { withCredentials: true });")).toEqual([]);
    expect(streamProblems("// new EventSource(url);\nnew EventSource(u, { withCredentials: true });")).toEqual([]);
  });

  describe('AuthService startup (F-H2, pinned)', () => {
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

    it('purges the access token but leaves a leftover refresh token and id token in place', () => {
      localStorage.setItem('vezha_access_token', 'leftover-access');
      localStorage.setItem('vezha_refresh_token', 'leftover-refresh');
      localStorage.setItem('vezha_id_token', 'leftover-id');
      const auth = TestBed.inject(AuthService);
      expect(localStorage.getItem('vezha_access_token')).toBeNull();
      expect(auth.getAccessToken()).toBeNull();
      // PINNED (F-H2): when the legacy reads are removed these two are purged at startup too
      expect(localStorage.getItem('vezha_refresh_token')).toBe('leftover-refresh');
      expect(localStorage.getItem('vezha_id_token')).toBe('leftover-id');
      expect(auth.getRefreshToken()).toBe('leftover-refresh');
    });

    it('a leftover refresh token or id token is not a session indicator: no /me request on startup', () => {
      localStorage.setItem('vezha_refresh_token', 'leftover-refresh');
      localStorage.setItem('vezha_id_token', 'leftover-id');
      TestBed.inject(AuthService);
      TestBed.inject(HttpTestingController).expectNone('/api/auth/me');
    });
  });
});
