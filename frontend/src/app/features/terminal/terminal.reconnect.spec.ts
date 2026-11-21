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
    reconnectOpen();
    const t = text();
    expect(t).toContain('\x1b[?1049l'); // leave a dead TUI's alternate screen
    expect(t).toContain('\r\n'.repeat(term().rows)); // old rows scroll into scrollback
    expect(t.endsWith('\x1b[H')).toBe(true); // new PTY starts at the viewport origin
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

  it('disposes the xterm only when the component is destroyed', () => {
    firstOpen();
    fixture.destroy();
    expect(term().disposed).toBe(true);
  });
});
