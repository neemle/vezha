/**
 * Shared helpers for the xterm-based views (terminal, container exec) so a
 * reconnect that opens a NEW shell keeps the old context on screen (VEZHA-242).
 */
import { signal } from '@angular/core';

/**
 * Lines of scrollback each xterm instance retains, set explicitly (xterm's own
 * default is 1000). The buffer now survives reconnects, so it must stay
 * bounded: xterm keeps about 12 bytes per cell, so 5000 lines of a 200-column
 * terminal is roughly 12 MB per open terminal, and the oldest lines are
 * dropped first.
 */
export const TERMINAL_SCROLLBACK_LINES = 5000;

/** How long the "agent restarted" banner of the non-xterm views stays up. */
export const RESTART_BANNER_MS = 6000;

/**
 * One "agent restarted: new session" notice (VEZHA-242) for views whose content
 * is not a text buffer (VNC) or that also want a screen-reader-visible marker
 * (exec). Showing it again while it is up (a rapid flap) only restarts the
 * timer, so there is never more than one notice. The view renders it as
 * `role="status"` while `visible()` is true.
 */
export class RestartBanner {
  readonly visible = signal(false);
  private timer: ReturnType<typeof setTimeout> | null = null;

  show(): void {
    this.clearTimer();
    this.visible.set(true);
    this.timer = setTimeout(() => this.hide(), RESTART_BANNER_MS);
  }

  hide(): void {
    this.clearTimer();
    this.visible.set(false);
  }

  private clearTimer(): void {
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
  }
}

/** The slice of xterm's Terminal the separator needs (keeps specs light). */
export interface SeparatorTerminal {
  rows: number;
  write(data: string): void;
  /** xterm's `Terminal.buffer`; optional so light fakes work (treated as the normal screen). */
  buffer?: {
    active: { type: string };
    normal?: { cursorX: number; cursorY: number };
  };
}

/**
 * Re-home the viewport WITHOUT a second separator: used when a new session
 * flapped before printing anything but a "[disconnected, reconnecting...]"
 * note was written into the empty viewport meanwhile. The note scrolls into
 * the scrollback and the cursor goes home again, so the next PTY still starts
 * at the viewport origin (QA, VEZHA-242).
 */
export function writeViewportHome(term: SeparatorTerminal): void {
  term.write('\r\n'.repeat(Math.max(1, term.rows)) + '\x1b[H');
}

/**
 * Mark the start of a new session without discarding the old one.
 *
 * The old screen is NOT cleared: the separator is appended after it, then the
 * whole viewport is scrolled into the scrollback (one newline per row) and the
 * cursor goes home. The new PTY therefore starts at the top of an empty
 * viewport exactly as after the former full reset, so TUIs that draw from the
 * origin (Far, mc) keep correct mouse coordinates, while everything the user
 * saw stays one scroll away.
 *
 * Before the separator the dead session's terminal modes are dropped: the
 * alternate screen (its content would otherwise never reach the scrollback),
 * mouse tracking, bracketed paste, application cursor keys, SGR attributes,
 * scroll region and a hidden cursor (a soft reset, DECSTR).
 *
 * `message` is the already-translated text. Only plain characters are used so
 * a translation cannot inject escape sequences.
 */
export function writeSessionSeparator(term: SeparatorTerminal, message: string): void {
  const safe = message.replace(/[\x00-\x1f\x7f-\x9f]/g, ' ');
  const alt = term.buffer?.active.type === 'alternate';
  const normal = term.buffer?.normal;
  const reset =
    // Leave the alternate screen, but ONLY when the old TUI is on it (QA,
    // VEZHA-242). Not `?1049l`: xterm applies its cursor restore (DECRC) even
    // on the normal screen, jumping the cursor to a stale saved spot so the
    // separator overwrote old lines. `?47l` only switches buffers, but xterm
    // then carries the TUI's last cursor position over, so the shell's own
    // position (kept in the normal buffer) is put back explicitly below.
    (alt ? '\x1b[?47l' : '') +
    '\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l' + // mouse tracking off
    '\x1b[?2004l\x1b[?1l' + // bracketed paste, application cursor keys off
    '\x1b[!p' + // DECSTR soft reset: attributes, scroll region, cursor visible
    '\x1b[0m' +
    // After DECSTR (origin mode off): back to where the shell was.
    (alt && normal ? `\x1b[${normal.cursorY + 1};${normal.cursorX + 1}H` : '');
  const line = `\r\n\x1b[2m── ${safe} ──\x1b[0m\r\n`;
  const pushToScrollback = '\r\n'.repeat(Math.max(1, term.rows));
  term.write(reset + line + pushToScrollback + '\x1b[H');
}
