import { Terminal } from '@xterm/xterm';
import { writeSessionSeparator, writeViewportHome, TERMINAL_SCROLLBACK_LINES } from './terminal-session';

/**
 * VEZHA-242 QA: writeSessionSeparator against the REAL xterm engine (no DOM
 * attach needed), not a fake. Proves what the dead session's last screen looks
 * like afterwards: every old line kept once, exactly one separator, an empty
 * viewport and the cursor at the origin for the new PTY.
 */

const MESSAGE = 'agent restarted: new session';

function make(rows = 10, cols = 40): Terminal {
  return new Terminal({ rows, cols, scrollback: TERMINAL_SCROLLBACK_LINES, allowProposedApi: true });
}

function write(term: Terminal, data: string): Promise<void> {
  return new Promise((resolve) => term.write(data, resolve));
}

function lines(term: Terminal): string[] {
  const b = term.buffer.active;
  const out: string[] = [];
  for (let i = 0; i < b.length; i++) out.push(b.getLine(i)?.translateToString(true) ?? '');
  return out;
}

function viewport(term: Terminal): string[] {
  const b = term.buffer.active;
  const out: string[] = [];
  for (let i = 0; i < term.rows; i++) out.push(b.getLine(b.viewportY + i)?.translateToString(true) ?? '');
  return out;
}

describe('writeSessionSeparator on real xterm (VEZHA-242)', () => {
  it('keeps every old line intact after a plain shell session, one separator, empty viewport', async () => {
    const term = make();
    for (let i = 1; i <= 30; i++) await write(term, `old line ${i}\r\n`);
    await write(term, '$ ');
    writeSessionSeparator(term, MESSAGE);
    await write(term, '');

    const all = lines(term);
    for (let i = 1; i <= 30; i++) {
      expect(all.filter((l) => l === `old line ${i}`).length, `old line ${i}`).toBe(1);
    }
    expect(all.filter((l) => l.includes(MESSAGE)).length).toBe(1);
    expect(viewport(term).every((l) => l === '')).toBe(true);
    expect(term.buffer.active.cursorX).toBe(0);
    expect(term.buffer.active.cursorY).toBe(0);
    term.dispose();
  });

  it('keeps old lines when the cursor was saved earlier (DECSC at a high row)', async () => {
    const term = make();
    for (let i = 1; i <= 5; i++) await write(term, `old line ${i}\r\n`);
    await write(term, '\x1b7'); // saved cursor near the bottom
    await write(term, 'tail text');
    writeSessionSeparator(term, MESSAGE);
    await write(term, '');
    const all = lines(term);
    for (let i = 1; i <= 5; i++) expect(all.filter((l) => l === `old line ${i}`).length).toBe(1);
    expect(all.filter((l) => l.includes(MESSAGE)).length).toBe(1);
    expect(all.some((l) => l === 'tail text')).toBe(true);
    term.dispose();
  });

  it('leaves an alt-screen TUI with mouse, paste, cursor and focus modes on and starts clean', async () => {
    const term = make();
    for (let i = 1; i <= 15; i++) await write(term, `old line ${i}\r\n`);
    await write(
      term,
      '\x1b[?1049h\x1b[?1000h\x1b[?1006h\x1b[?2004h\x1b[?1h\x1b[?1004h\x1b[?25l\x1b[2J\x1b[HTUI SCREEN',
    );
    expect(term.buffer.active.type).toBe('alternate');

    writeSessionSeparator(term, MESSAGE);
    await write(term, '');

    expect(term.buffer.active.type).toBe('normal');
    const modes = term.modes;
    expect(modes.mouseTrackingMode).toBe('none');
    expect(modes.bracketedPasteMode).toBe(false);
    expect(modes.applicationCursorKeysMode).toBe(false);
    expect(modes.sendFocusMode).toBe(false);
    const all = lines(term);
    expect(all.some((l) => l.includes('TUI SCREEN'))).toBe(false); // alt content is never in the scrollback
    for (let i = 1; i <= 15; i++) expect(all.filter((l) => l === `old line ${i}`).length).toBe(1);
    expect(all.filter((l) => l.includes(MESSAGE)).length).toBe(1);
    expect(viewport(term).every((l) => l === '')).toBe(true);
    expect(term.buffer.active.cursorY).toBe(0);

    // The new shell's first output starts at the origin and mouse reporting stays off.
    await write(term, 'new$ ');
    expect(viewport(term)[0]).toBe('new$ ');
    term.dispose();
  });

  it('an alt-screen TUI entered with ?47h (no cursor save) keeps every old line too', async () => {
    const term = make();
    for (let i = 1; i <= 15; i++) await write(term, `old line ${i}\r\n`);
    await write(term, '\x1b[?47h\x1b[2J\x1b[5;5HTUI');
    writeSessionSeparator(term, MESSAGE);
    await write(term, '');
    const all = lines(term);
    expect(term.buffer.active.type).toBe('normal');
    for (let i = 1; i <= 15; i++) expect(all.filter((l) => l === `old line ${i}`).length).toBe(1);
    expect(all.filter((l) => l.includes(MESSAGE)).length).toBe(1);
    term.dispose();
  });

  it('a second separator after more output appends, the first separator stays', async () => {
    const term = make();
    await write(term, 'A\r\n');
    writeSessionSeparator(term, MESSAGE);
    await write(term, 'B\r\n');
    writeSessionSeparator(term, MESSAGE);
    await write(term, '');
    const all = lines(term);
    expect(all.filter((l) => l.includes(MESSAGE)).length).toBe(2);
    expect(all.indexOf('A')).toBeLessThan(all.indexOf('B'));
    term.dispose();
  });

  it('a flap that only printed a disconnect note is re-homed: the next prompt starts at row 0', async () => {
    const term = make();
    for (let i = 1; i <= 12; i++) await write(term, `old line ${i}\r\n`);
    writeSessionSeparator(term, MESSAGE);
    await write(term, '\r\n\x1b[33m[disconnected, reconnecting in 1s…]\x1b[0m\r\n'); // what onReconnecting writes
    expect(term.buffer.active.cursorY).toBeGreaterThan(0); // the note moved the origin
    writeViewportHome(term);
    await write(term, 'new$ ');
    const all = lines(term);
    expect(all.filter((l) => l.includes(MESSAGE)).length).toBe(1);
    expect(all.filter((l) => l.includes('[disconnected')).length).toBe(1);
    expect(viewport(term)[0]).toBe('new$ ');
    expect(term.buffer.active.cursorY).toBe(0);
    for (let i = 1; i <= 12; i++) expect(all.filter((l) => l === `old line ${i}`).length).toBe(1);
    term.dispose();
  });

  it('strips control characters from the translated text (no escape injection)', async () => {
    const term = make();
    writeSessionSeparator(term, 'x\x1b[2Jy\x07z');
    await write(term, '');
    expect(term.buffer.active.length).toBeGreaterThan(0);
    expect(lines(term).some((l) => l.includes('x [2Jy z'))).toBe(true);
    term.dispose();
  });
});
