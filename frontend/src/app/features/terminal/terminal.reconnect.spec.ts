import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { TranslateModule } from '@ngx-translate/core';
import { of } from 'rxjs';
import { TerminalComponent } from './terminal.component';
import { ServerService } from '../../core/api/server.service';
import { WebSocketService, ReconnectingOptions } from '../../core/services/websocket.service';
import { TERMINAL_SCROLLBACK_LINES } from '../../core/services/terminal-session';

/**
 * VEZHA-242: a reconnect after the agent restarts keeps the xterm instance (and
 * its scrollback), marks the boundary with one visible separator line and never
 * does so for the first connect or after a revocation.
 */

interface FakeTerm {
  options: Record<string, unknown>;
  rows: number;
  written: string[];
  resetCount: number;
  disposed: boolean;
}

const fake = vi.hoisted(() => {
  const instances: unknown[] = [];
  class FakeTerminal {
    options: Record<string, unknown>;
    rows = 24;
    cols = 80;
    written: string[] = [];
    resetCount = 0;
    disposed = false;
    buffer = { active: { cursorY: 3 } };
    constructor(options: Record<string, unknown>) {
      this.options = options;
      instances.push(this);
    }
    loadAddon(): void {}
    open(): void {}
    onData(): void {}
    write(data: string | Uint8Array): void {
      this.written.push(typeof data === 'string' ? data : `<${data.byteLength} bytes>`);
    }
    reset(): void {
      this.resetCount += 1;
    }
    dispose(): void {
      this.disposed = true;
    }
  }
  return { instances, FakeTerminal };
});

vi.mock('@xterm/xterm', () => ({ Terminal: fake.FakeTerminal }));
vi.mock('@xterm/addon-fit', () => ({
  FitAddon: class {
    fit(): void {}
  },
}));

describe('TerminalComponent reconnect keeps context (VEZHA-242)', () => {
  let fixture: ComponentFixture<TerminalComponent>;
  let opts: ReconnectingOptions;
  let connect: ReturnType<typeof vi.fn>;

  const term = () => fake.instances[fake.instances.length - 1] as FakeTerm;
  const text = () => term().written.join('');
  const SEPARATOR = 'sessionRestart.banner'; // untranslated key echoes in tests
  const separators = () => text().split(SEPARATOR).length - 1;
  const frame = (n = 5) => ({ data: new ArrayBuffer(n) }) as MessageEvent;

  /** Drive the callbacks the way WebSocketService does for a flap. */
  const firstOpen = () => {
    opts.onOpen?.({ reconnect: false, attempt: 0 });
  };
  const reconnectOpen = () => {
    opts.onOpen?.({ reconnect: true, attempt: 1 });
    opts.onReconnected?.({ attempt: 1 });
  };

  beforeEach(async () => {
    fake.instances.length = 0;
    vi.stubGlobal(
      'ResizeObserver',
      class {
        observe(): void {}
        disconnect(): void {}
      },
    );
    connect = vi.fn((_path: string, o: ReconnectingOptions) => {
      opts = o;
      return {
        socket: () => null,
        send: vi.fn().mockReturnValue(false),
        isConnected: () => false,
        reconnectNow: vi.fn(),
        close: vi.fn(),
      };
    });

    await TestBed.configureTestingModule({
      imports: [TerminalComponent, TranslateModule.forRoot()],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        {
          provide: ServerService,
          useValue: { getById: vi.fn().mockReturnValue(of({ id: 's', name: 'S', hostname: 'h' })) },
        },
        { provide: WebSocketService, useValue: { connectReconnecting: connect } },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(TerminalComponent);
    fixture.componentRef.setInput('clusterId', 'c1');
    fixture.componentRef.setInput('serverId', 's');
    fixture.detectChanges();
    await vi.waitFor(() => expect(connect).toHaveBeenCalledTimes(1));
  });

  afterEach(() => vi.unstubAllGlobals());

  it('sets an explicit, bounded scrollback', () => {
    expect(TERMINAL_SCROLLBACK_LINES).toBeGreaterThan(0);
    expect(TERMINAL_SCROLLBACK_LINES).toBeLessThanOrEqual(10_000);
    expect(term().options['scrollback']).toBe(TERMINAL_SCROLLBACK_LINES);
  });

  it('first connect writes no separator and keeps a clean buffer', () => {
    firstOpen();
    expect(separators()).toBe(0);
    expect(term().resetCount).toBe(0);
    expect(text()).not.toContain('\x1bc');
  });

  it('a reconnect keeps the xterm instance and its buffer, and writes the separator once', () => {
    firstOpen();
    opts.onMessage?.(frame());
    const before = fake.instances.length;
    opts.onReconnecting?.({ reason: 'close', idleMs: 0, delayMs: 1000, attempt: 1 });
    reconnectOpen();

    expect(fake.instances.length).toBe(before); // same instance, not rebuilt
    expect(term().disposed).toBe(false);
    expect(term().resetCount).toBe(0); // buffer + scrollback never cleared
    expect(text()).not.toContain('\x1bc'); // no RIS either
    expect(separators()).toBe(1);
    expect(text()).toContain('<5 bytes>'); // old output still in the write history
  });

  it('writes the separator before the new session output', () => {
    firstOpen();
    opts.onMessage?.(frame());
    reconnectOpen();
    opts.onMessage?.(frame(7));
    const t = text();
    expect(t.indexOf(SEPARATOR)).toBeLessThan(t.indexOf('<7 bytes>'));
  });

  it('writes one separator per reconnect, not per flap without output', () => {
    firstOpen();
    opts.onMessage?.(frame());
    reconnectOpen(); // new session #1
    // The new session flaps twice before producing any output.
    opts.onReconnecting?.({ reason: 'close', idleMs: 0, delayMs: 500, attempt: 1 });
    reconnectOpen();
    opts.onReconnecting?.({ reason: 'close', idleMs: 0, delayMs: 500, attempt: 1 });
    reconnectOpen();
    expect(separators()).toBe(1);

    // Output arrives, then a real second restart: a second separator.
    opts.onMessage?.(frame());
    reconnectOpen();
    expect(separators()).toBe(2);
  });

  it('pushes the old viewport into scrollback and leaves the alt screen so a TUI keeps its origin', () => {
    firstOpen();
    opts.onMessage?.(frame());
    (term() as unknown as { buffer: { active: { type: string } } }).buffer.active.type = 'alternate';
    reconnectOpen();
    const t = text();
    expect(t).toContain('\x1b[?47l'); // leave a dead TUI's alternate screen
    expect(t).toContain('\r\n'.repeat(term().rows)); // old rows scroll into scrollback
    expect(t.endsWith('\x1b[H')).toBe(true); // new PTY starts at the viewport origin
  });

  it('VEZHA-147: an ended session says so, keeps the buffer and is not connected', () => {
    firstOpen();
    opts.onMessage?.(frame());
    expect(fixture.componentInstance.connected()).toBe(true);
    opts.onSessionEnded?.();
    expect(text()).toContain('[session ended]');
    expect(text()).not.toContain('reconnecting');
    expect(term().resetCount).toBe(0);
    expect(term().disposed).toBe(false);
    expect(fixture.componentInstance.connected()).toBe(false);
  });

  it('a revoked session shows no separator and keeps the buffer', () => {
    firstOpen();
    opts.onMessage?.(frame());
    opts.onRevoked?.();
    expect(separators()).toBe(0);
    expect(term().resetCount).toBe(0);
    expect(fixture.componentInstance.revoked()).toBe(true);
    // A stray late reconnect callback must not paint a separator either.
    opts.onReconnected?.({ attempt: 1 });
    expect(separators()).toBe(0);
  });

  // ---- QA additions (VEZHA-242) ----
  const note = () => opts.onReconnecting?.({ reason: 'close', idleMs: 0, delayMs: 500, attempt: 1 });
  const homes = () => text().split('\x1b[H').length - 1;

  it('QA: 3 rapid flaps with notes: one separator, the viewport re-homed after each later note', () => {
    firstOpen();
    opts.onMessage?.(frame());
    note();
    reconnectOpen(); // separator + home
    note();
    reconnectOpen(); // note only: re-home, no 2nd separator
    note();
    reconnectOpen(); // same
    expect(separators()).toBe(1);
    expect(homes()).toBe(3);
    // Each re-home pushes a full viewport, so a following prompt starts at row 0.
    expect(text().split('\r\n'.repeat(term().rows)).length - 1).toBeGreaterThanOrEqual(3);
  });

  it('QA: a duplicate re-open callback with no note in between writes nothing extra', () => {
    firstOpen();
    opts.onMessage?.(frame());
    reconnectOpen();
    const before = term().written.length;
    reconnectOpen();
    expect(term().written.length).toBe(before);
  });

  it('QA: after output, a note and a new restart: a second separator (note not mistaken for a skip)', () => {
    firstOpen();
    opts.onMessage?.(frame());
    reconnectOpen();
    opts.onMessage?.(frame());
    note();
    reconnectOpen();
    expect(separators()).toBe(2);
    expect(homes()).toBe(2); // no extra re-home: the separator already homes
  });

  it('QA: on the normal screen no alt-screen leave is written (1049l would jump the cursor and overwrite old lines)', () => {
    firstOpen();
    opts.onMessage?.(frame());
    reconnectOpen();
    expect(text()).not.toContain('\x1b[?1049l');
    expect(text()).not.toContain('\x1b[?47l');
  });

  it('QA: order of the reset sequence: modes off, then separator, then viewport push, then home', () => {
    firstOpen();
    opts.onMessage?.(frame());
    (term() as unknown as { buffer: { active: { type: string } } }).buffer.active.type = 'alternate';
    reconnectOpen();
    const t = text();
    const leave = t.indexOf('\x1b[?47l');
    const mouse = t.indexOf('\x1b[?1000l');
    const paste = t.indexOf('\x1b[?2004l');
    const sep = t.indexOf(SEPARATOR);
    const push = t.indexOf('\r\n'.repeat(term().rows));
    const home = t.lastIndexOf('\x1b[H');
    expect(leave).toBeGreaterThanOrEqual(0);
    expect(mouse).toBeGreaterThan(leave);
    expect(paste).toBeGreaterThan(mouse);
    expect(sep).toBeGreaterThan(paste);
    expect(push).toBeGreaterThan(sep);
    expect(home).toBeGreaterThan(push);
  });

  it('QA: a revocation after a reconnect: late reconnect callbacks add nothing to the buffer', () => {
    firstOpen();
    opts.onMessage?.(frame());
    note();
    reconnectOpen();
    opts.onRevoked?.();
    const before = term().written.length;
    reconnectOpen();
    opts.onReconnected?.({ attempt: 2 });
    expect(term().written.length).toBe(before);
    expect(separators()).toBe(1);
  });

  it('QA: destroying the component stops further separators and disposes once', () => {
    firstOpen();
    opts.onMessage?.(frame());
    fixture.destroy();
    expect(term().disposed).toBe(true);
    // The real service detaches its handlers on close(); a stray callback must still not throw.
    expect(() => opts.onReconnected?.({ attempt: 1 })).not.toThrow();
  });

  it('disposes the xterm only when the component is destroyed', () => {
    firstOpen();
    fixture.destroy();
    expect(term().disposed).toBe(true);
  });
});
