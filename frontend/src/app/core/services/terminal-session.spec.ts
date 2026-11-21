import { RestartBanner, RESTART_BANNER_MS, writeSessionSeparator, writeViewportHome } from './terminal-session';

/** VEZHA-242 QA: the shared helpers on their own. */
describe('RestartBanner', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it('is hidden at first, shows, and hides after RESTART_BANNER_MS', () => {
    const b = new RestartBanner();
    expect(b.visible()).toBe(false);
    b.show();
    expect(b.visible()).toBe(true);
    vi.advanceTimersByTime(RESTART_BANNER_MS);
    expect(b.visible()).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('hide() is idempotent and cancels the timer; a show after hide works again', () => {
    const b = new RestartBanner();
    b.hide();
    b.show();
    b.hide();
    b.hide();
    expect(b.visible()).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
    b.show();
    expect(b.visible()).toBe(true);
    expect(vi.getTimerCount()).toBe(1);
  });

  it('repeated show() never leaves more than one timer', () => {
    const b = new RestartBanner();
    for (let i = 0; i < 5; i++) b.show();
    expect(vi.getTimerCount()).toBe(1);
  });
});

describe('separator sequences', () => {
  const sink = (rows: number) => {
    const writes: string[] = [];
    return { rows, writes, write: (d: string) => void writes.push(d) };
  };

  it('writeSessionSeparator leaves the alt screen only when active, and survives rows = 0', () => {
    const t = sink(0);
    writeSessionSeparator(t, 'x');
    const out = t.writes.join('');
    expect(out).not.toContain('\x1b[?1049l'); // normal screen (no buffer info): no DECRC jump
    expect(out).not.toContain('\x1b[?47l');
    expect(out.endsWith('\r\n\x1b[H')).toBe(true); // at least one push even for rows = 0

    const alt = { ...sink(5), buffer: { active: { type: 'alternate' }, normal: { cursorX: 2, cursorY: 3 } } };
    writeSessionSeparator(alt, 'x');
    const altOut = alt.writes.join('');
    expect(altOut).toContain('\x1b[?47l');
    expect(altOut.indexOf('\x1b[4;3H')).toBeGreaterThan(altOut.indexOf('\x1b[!p')); // after the soft reset
    const normal = { ...sink(5), buffer: { active: { type: 'normal' } } };
    writeSessionSeparator(normal, 'x');
    expect(normal.writes.join('')).not.toContain('\x1b[?1049l');
  });

  it('writeViewportHome pushes one viewport and homes, with no separator text', () => {
    const t = sink(7);
    writeViewportHome(t);
    expect(t.writes.join('')).toBe('\r\n'.repeat(7) + '\x1b[H');
  });
});
