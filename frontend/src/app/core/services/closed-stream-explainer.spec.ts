import { ClosedStreamExplainer } from './closed-stream-explainer';

describe('ClosedStreamExplainer (VEZHA-221)', () => {
  let fetchMock: ReturnType<typeof vi.fn>;

  function answer(status: number, contentType = 'application/json'): Response {
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: { get: (n: string) => (n.toLowerCase() === 'content-type' ? contentType : null) },
      body: null,
    } as unknown as Response;
  }

  beforeEach(() => {
    fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
  });
  afterEach(() => vi.unstubAllGlobals());

  it('403/404 with a JSON body is revoked, everything else is other', async () => {
    const cases: [Response | Error, 'revoked' | 'other'][] = [
      [answer(403), 'revoked'],
      [answer(404), 'revoked'],
      [answer(403, 'text/html'), 'other'],
      [answer(200), 'other'],
      [answer(401), 'other'],
      [answer(503), 'other'],
      [new TypeError('Failed to fetch'), 'other'],
    ];
    for (const [outcome, expected] of cases) {
      fetchMock.mockReset();
      if (outcome instanceof Error) fetchMock.mockRejectedValue(outcome);
      else fetchMock.mockResolvedValue(outcome);
      expect(await new ClosedStreamExplainer().explain('c1', 's1')).toBe(expected);
    }
  });

  it('asks the server detail route with the ids encoded, and only once per instance', async () => {
    fetchMock.mockResolvedValue(answer(403));
    const explainer = new ClosedStreamExplainer();
    expect(await explainer.explain('c/1', 's 1')).toBe('revoked');
    expect(fetchMock.mock.calls[0][0]).toBe('/api/clusters/c%2F1/servers/s%201');
    expect(await explainer.explain('c/1', 's 1')).toBeNull();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('answers null when destroyed before the call or while it is pending', async () => {
    const before = new ClosedStreamExplainer();
    before.destroy();
    expect(await before.explain('c1', 's1')).toBeNull();
    expect(fetchMock).not.toHaveBeenCalled();

    let settle: (r: Response) => void = () => undefined;
    fetchMock.mockImplementation(() => new Promise<Response>((r) => { settle = r; }));
    const pending = new ClosedStreamExplainer();
    const result = pending.explain('c1', 's1');
    pending.destroy();
    settle(answer(403));
    expect(await result).toBeNull();
  });
});
