import { ACCESS_PROBE_TIMEOUT_MS, probeServerAccess, serverAccessProbeUrl } from './access-probe';

/** VEZHA-221 QA: the probe helper on its own (the service specs mock it at the fetch level). */
describe('access-probe (VEZHA-221)', () => {
  function answer(status: number, contentType: string | null = 'application/json'): Response {
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: { get: (n: string) => (n.toLowerCase() === 'content-type' ? contentType : null) },
      body: null,
    } as unknown as Response;
  }

  let fetchMock: ReturnType<typeof vi.fn>;
  beforeEach(() => {
    fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('builds the URL from encoded ids: an id cannot add a path segment, query or traversal', () => {
    expect(serverAccessProbeUrl('c1', 's1')).toBe('/api/clusters/c1/servers/s1');
    const url = serverAccessProbeUrl('a/../b?x=1', 's#2/..');
    expect(url).not.toContain('?');
    expect(url).not.toContain('#');
    expect(url.split('/')).toHaveLength(6); // '', api, clusters, <id>, servers, <id>
    expect(url).toContain('a%2F..%2Fb%3Fx%3D1');
  });

  it('sends one GET with the session cookie, no cache, asking for JSON', async () => {
    fetchMock.mockResolvedValue(answer(200));
    expect(await probeServerAccess('/api/x')).toBe('accessible');
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const init = fetchMock.mock.calls[0][1];
    expect(init.method).toBe('GET');
    expect(init.credentials).toBe('include');
    expect(init.cache).toBe('no-store');
    expect(init.headers.Accept).toBe('application/json');
  });

  it('classifies the statuses', async () => {
    const table: [number, string | null, string][] = [
      [200, 'application/json', 'accessible'],
      [403, 'application/json; charset=utf-8', 'revoked'],
      [404, 'application/json', 'revoked'],
      [403, 'text/html', 'unknown'],
      [404, null, 'unknown'],
      [401, 'application/json', 'unauthenticated'],
      [500, 'application/json', 'unknown'],
      [502, 'text/html', 'unknown'],
      [429, 'application/json', 'unknown'],
    ];
    for (const [status, type, want] of table) {
      fetchMock.mockResolvedValueOnce(answer(status, type));
      expect(await probeServerAccess('/api/x'), `${status} ${type}`).toBe(want);
    }
  });

  it('a network error is no verdict and never throws', async () => {
    fetchMock.mockRejectedValue(new TypeError('Failed to fetch'));
    expect(await probeServerAccess('/api/x')).toBe('unknown');
  });

  it('aborts after the timeout and leaves no timer behind', async () => {
    vi.useFakeTimers();
    fetchMock.mockImplementation(
      (_u: string, init: { signal: AbortSignal }) =>
        new Promise((_res, rej) => init.signal.addEventListener('abort', () => rej(new Error('abort')))),
    );
    const pending = probeServerAccess('/api/x');
    await vi.advanceTimersByTimeAsync(ACCESS_PROBE_TIMEOUT_MS);
    expect(await pending).toBe('unknown');
    expect(vi.getTimerCount()).toBe(0);
  });

  it('clears its timeout when the answer comes in time', async () => {
    vi.useFakeTimers();
    fetchMock.mockResolvedValue(answer(200));
    await probeServerAccess('/api/x');
    expect(vi.getTimerCount()).toBe(0);
  });
});
