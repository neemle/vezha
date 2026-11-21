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

  // ---- QA additions (VEZHA-242) ----
  const canvas = () => (fixture.nativeElement as HTMLElement).querySelector('canvas.vnc-canvas')!;
  const jpeg = () => new Uint8Array([0xff, 0xd8, 0xff, 0xd9]).buffer;

  it('QA: three rapid flaps within the window: one banner, hidden RESTART_BANNER_MS after the LAST flap', () => {
    for (let i = 0; i < 3; i++) {
      opts.onReconnected?.({ attempt: 1 });
      vi.advanceTimersByTime(1000);
    }
    fixture.detectChanges();
    expect(banners().length).toBe(1);
    vi.advanceTimersByTime(RESTART_BANNER_MS - 1001);
    fixture.detectChanges();
    expect(banners().length).toBe(1);
    vi.advanceTimersByTime(1001);
    fixture.detectChanges();
    expect(banners().length).toBe(0);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('QA: destroying during the banner timer clears the timer and the banner', () => {
    opts.onReconnected?.({ attempt: 1 });
    expect(vi.getTimerCount()).toBeGreaterThanOrEqual(1);
    const before = vi.getTimerCount();
    fixture.destroy();
    expect(vi.getTimerCount()).toBeLessThan(before);
    expect(() => vi.advanceTimersByTime(RESTART_BANNER_MS * 2)).not.toThrow();
    expect(fixture.componentInstance.restartBanner.visible()).toBe(false);
  });

  it('QA: the dead session frame is dimmed from the reconnect until the first frame of the new session', () => {
    const urlApi = URL as unknown as Record<string, unknown>;
    const saved = { c: urlApi['createObjectURL'], r: urlApi['revokeObjectURL'] };
    urlApi['createObjectURL'] = vi.fn(() => 'blob:x');
    urlApi['revokeObjectURL'] = vi.fn();
    opts.onOpen?.({ reconnect: false, attempt: 0 });
    fixture.detectChanges();
    expect(canvas().classList.contains('vnc-stale')).toBe(false); // first connect: never dimmed

    opts.onReconnected?.({ attempt: 1 });
    fixture.detectChanges();
    expect(canvas().classList.contains('vnc-stale')).toBe(true);

    opts.onMessage?.({ data: new ArrayBuffer(0) } as MessageEvent); // a heartbeat is not a frame
    fixture.detectChanges();
    expect(canvas().classList.contains('vnc-stale')).toBe(true);

    opts.onMessage?.({ data: jpeg() } as MessageEvent);
    fixture.detectChanges();
    expect(canvas().classList.contains('vnc-stale')).toBe(false);
    urlApi['createObjectURL'] = saved.c;
    urlApi['revokeObjectURL'] = saved.r;
  });

  it('QA: a revoked view never starts dimming or showing a banner on a late callback', () => {
    opts.onRevoked?.();
    opts.onReconnected?.({ attempt: 1 });
    fixture.detectChanges();
    expect(fixture.componentInstance.awaitingFrame()).toBe(false);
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
