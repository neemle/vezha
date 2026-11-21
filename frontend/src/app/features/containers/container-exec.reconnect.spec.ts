import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { TranslateModule } from '@ngx-translate/core';
import { of } from 'rxjs';
import { ContainerExecComponent } from './container-exec.component';
import { ServerService } from '../../core/api/server.service';
import { WebSocketService, ReconnectingOptions } from '../../core/services/websocket.service';
import { TERMINAL_SCROLLBACK_LINES, RESTART_BANNER_MS } from '../../core/services/terminal-session';

/**
 * VEZHA-242: like the terminal, the exec view keeps its xterm buffer across a
 * reconnect, writes one separator and shows a role=status notice; never on the
 * first connect or after a revocation.
 */
interface FakeTerm {
  options: Record<string, unknown>;
  written: string[];
  resetCount: number;
}

const fake = vi.hoisted(() => {
  const instances: unknown[] = [];
  class FakeTerminal {
    options: Record<string, unknown>;
    rows = 24;
    cols = 80;
    written: string[] = [];
    resetCount = 0;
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
    dispose(): void {}
  }
  return { instances, FakeTerminal };
});

vi.mock('@xterm/xterm', () => ({ Terminal: fake.FakeTerminal }));
vi.mock('@xterm/addon-fit', () => ({
  FitAddon: class {
    fit(): void {}
  },
}));

describe('ContainerExecComponent reconnect keeps context (VEZHA-242)', () => {
  let fixture: ComponentFixture<ContainerExecComponent>;
  let opts: ReconnectingOptions;
  let connect: ReturnType<typeof vi.fn>;

  const term = () => fake.instances[fake.instances.length - 1] as FakeTerm;
  const text = () => term().written.join('');
  const separators = () => text().split('sessionRestart.banner').length - 1;
  const banners = () =>
    (fixture.nativeElement as HTMLElement).querySelectorAll('.restart-banner[role="status"]');
  const frame = () => ({ data: new ArrayBuffer(4) }) as MessageEvent;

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
      imports: [ContainerExecComponent, TranslateModule.forRoot()],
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
    fixture = TestBed.createComponent(ContainerExecComponent);
    fixture.componentRef.setInput('clusterId', 'c1');
    fixture.componentRef.setInput('serverId', 's');
    fixture.componentRef.setInput('containerId', 'ctr');
    fixture.detectChanges();
    await vi.waitFor(() => expect(connect).toHaveBeenCalledTimes(1));
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('sets an explicit, bounded scrollback', () => {
    expect(term().options['scrollback']).toBe(TERMINAL_SCROLLBACK_LINES);
  });

  it('first connect: no separator, no banner, no reset', () => {
    opts.onOpen?.({ reconnect: false, attempt: 0 });
    fixture.detectChanges();
    expect(separators()).toBe(0);
    expect(banners().length).toBe(0);
    expect(term().resetCount).toBe(0);
  });

  it('a reconnect keeps the buffer, writes one separator and shows one banner', () => {
    vi.useFakeTimers();
    opts.onOpen?.({ reconnect: false, attempt: 0 });
    opts.onMessage?.(frame());
    opts.onOpen?.({ reconnect: true, attempt: 1 });
    opts.onReconnected?.({ attempt: 1 });
    // a flap before the new shell prints anything
    opts.onOpen?.({ reconnect: true, attempt: 1 });
    opts.onReconnected?.({ attempt: 1 });
    fixture.detectChanges();

    expect(term().resetCount).toBe(0);
    expect(text()).not.toContain('\x1bc');
    expect(separators()).toBe(1);
    expect(banners().length).toBe(1);
    vi.advanceTimersByTime(RESTART_BANNER_MS);
    fixture.detectChanges();
    expect(banners().length).toBe(0);
  });

  it('a revocation: no separator, no banner', () => {
    opts.onMessage?.(frame());
    opts.onRevoked?.();
    opts.onReconnected?.({ attempt: 1 });
    fixture.detectChanges();
    expect(separators()).toBe(0);
    expect(banners().length).toBe(0);
    expect(fixture.componentInstance.revoked()).toBe(true);
  });
});
