import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { TranslateModule } from '@ngx-translate/core';
import { of } from 'rxjs';
import { VncComponent } from './vnc.component';
import { ServerService } from '../../core/api/server.service';
import { WebSocketService, ReconnectingOptions } from '../../core/services/websocket.service';
import { RESTART_BANNER_MS } from '../../core/services/terminal-session';

/**
 * VEZHA-242: a reconnect that opens a new VNC session shows one
 * `role="status"` notice for a few seconds; never on the first connect and
 * never after a revocation.
 */
describe('VncComponent restart banner (VEZHA-242)', () => {
  let fixture: ComponentFixture<VncComponent>;
  let opts: ReconnectingOptions;
  let connect: ReturnType<typeof vi.fn>;

  const banners = () =>
    (fixture.nativeElement as HTMLElement).querySelectorAll('.restart-banner[role="status"]');

  beforeEach(async () => {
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
      imports: [VncComponent, TranslateModule.forRoot()],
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
    fixture = TestBed.createComponent(VncComponent);
    fixture.componentRef.setInput('clusterId', 'c1');
    fixture.componentRef.setInput('serverId', 's');
    fixture.detectChanges();
    await vi.waitFor(() => expect(connect).toHaveBeenCalledTimes(1));
    vi.useFakeTimers();
  });

  afterEach(() => vi.useRealTimers());

  it('first connect shows no banner', () => {
    opts.onOpen?.({ reconnect: false, attempt: 0 });
    fixture.detectChanges();
    expect(banners().length).toBe(0);
  });

  it('a reconnect shows one status banner with the message, then hides it', () => {
    opts.onOpen?.({ reconnect: false, attempt: 0 });
    opts.onOpen?.({ reconnect: true, attempt: 1 });
    opts.onReconnected?.({ attempt: 1 });
    fixture.detectChanges();
    expect(banners().length).toBe(1);
    expect(banners()[0].textContent).toContain('sessionRestart.banner');

    vi.advanceTimersByTime(RESTART_BANNER_MS - 1);
    fixture.detectChanges();
    expect(banners().length).toBe(1);
    vi.advanceTimersByTime(1);
    fixture.detectChanges();
    expect(banners().length).toBe(0);
  });

  it('a rapid flap keeps a single banner and restarts its timer', () => {
    opts.onReconnected?.({ attempt: 1 });
    vi.advanceTimersByTime(RESTART_BANNER_MS - 100);
    opts.onReconnected?.({ attempt: 1 });
    fixture.detectChanges();
    expect(banners().length).toBe(1);
    vi.advanceTimersByTime(RESTART_BANNER_MS - 100);
    fixture.detectChanges();
    expect(banners().length).toBe(1); // timer was restarted by the second flap
    vi.advanceTimersByTime(100);
    fixture.detectChanges();
    expect(banners().length).toBe(0);
  });

  it('a revocation removes the banner and later callbacks show none', () => {
    opts.onReconnected?.({ attempt: 1 });
    opts.onRevoked?.();
    fixture.detectChanges();
    expect(banners().length).toBe(0);
    opts.onReconnected?.({ attempt: 1 });
    fixture.detectChanges();
    expect(banners().length).toBe(0);
    expect(fixture.componentInstance.revoked()).toBe(true);
  });
});
