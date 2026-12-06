import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { TranslateModule } from '@ngx-translate/core';
import { of } from 'rxjs';
import {
  VncComponent,
  BACK_RESUME_WAIT_MS,
  DESKTOP_STALL_RECONNECT_MS,
  RDP_LOGIN_ACK_TIMEOUT_MS,
} from './vnc.component';
import { ServerService } from '../../core/api/server.service';
import { WebSocketService, ReconnectingOptions } from '../../core/services/websocket.service';

/**
 * VEZHA-26 E-VIEW-3 (QA F-QA-4, F-QA-5), the viewer's two rules about the agent's capture loop.
 *
 * F-QA-5: "Back to the screen" within the first moments after a sign-in ended must WAIT for the
 * restarted loop's first frame instead of asking for a new session: on a release agent that frame
 * follows the `rdp_error` by 0.55-0.6 s, so a click inside that time used to reconnect although the
 * picture was about to be live. A frame ends the wait; with none (an agent that does not restart its
 * stream) the new session is asked for once BACK_RESUME_WAIT_MS after the END of the sign-in.
 *
 * F-QA-4: the viewer's 15 s stall watch against the cadence the real capture loop has on a desktop
 * that does not change (a keep-frame every 5 s, 5.0 to 5.5 s measured natively, also after a
 * restart), which the simulator's `--static-desktop` now plays (`mock-agent`, `frame_cadence.rs`).
 * Time is the fake clock of vitest: nothing here reads a wall clock.
 *
 * Same harness as `vnc.eview2.spec.ts`.
 */

/** The agent's `KEEPALIVE_FRAME_INTERVAL` (capture.rs) and the simulator's `KEEP_FRAME_EVERY`. */
const KEEP_FRAME_MS = 5_000;
/** The longest gap measured on the real loop on a static desktop (native, release): 5 478 ms. */
const LONGEST_REAL_GAP_MS = 5_500;
/** The first frame of the restarted loop after the error, on a release agent (worst of 200: 595 ms). */
const RESTART_FIRST_FRAME_MS = 600;

class FakeImage {
  static pending: FakeImage[] = [];
  onload: (() => void) | null = null;
  onerror: (() => void) | null = null;
  width = 640;
  height = 360;
  private _src = '';
  set src(v: string) {
    this._src = v;
    FakeImage.pending.push(this);
  }
  get src(): string {
    return this._src;
  }
}

describe('VncComponent: Back to the screen waits for the restarted stream; a static desktop is not a dead one (VEZHA-26 E-VIEW-3)', () => {
  let fixture: ComponentFixture<VncComponent>;
  let comp: VncComponent;
  let opts: ReconnectingOptions;
  let connect: ReturnType<typeof vi.fn>;
  let send: ReturnType<typeof vi.fn>;
  let reconnectNow: ReturnType<typeof vi.fn>;
  let urlApi: Record<string, unknown>;

  const el = () => fixture.nativeElement as HTMLElement;
  const q = (sel: string) => el().querySelector(sel);

  const tagged = (tag: number, body: string): ArrayBuffer => {
    const bytes = new TextEncoder().encode(body);
    const out = new Uint8Array(1 + bytes.length);
    out[0] = tag;
    out.set(bytes, 1);
    return out.buffer;
  };
  const status = (obj: Record<string, unknown>) => tagged(0x03, JSON.stringify(obj));
  const hello = () =>
    status({ type: 'vnc_hello', v: 1, capture: 'legacy', rdp_bridge: 'available', agent_version: '0.8.99', os: 'windows' });
  const rawFrame = () => new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0xff, 0xd9]).buffer;
  const deliver = (data: ArrayBuffer) => {
    opts.onMessage?.({ data } as MessageEvent);
    fixture.detectChanges();
  };
  const decodeAll = () => {
    for (const img of FakeImage.pending.splice(0)) img.onload?.();
    fixture.detectChanges();
  };
  const paintRaw = () => {
    deliver(rawFrame());
    decodeAll();
  };
  // for the long loops: no change detection inside them (it is the slow part, and hundreds of rounds of
  // it make Angular report endless change notifications); the state is read at the end
  const quickPaint = () => {
    opts.onMessage?.({ data: rawFrame() } as MessageEvent);
    for (const img of FakeImage.pending.splice(0)) img.onload?.();
  };
  const advance = (ms: number) => {
    vi.advanceTimersByTime(ms);
    fixture.detectChanges();
  };
  const reopen = () => {
    opts.onOpen?.({ reconnect: true, attempt: 1 });
    fixture.detectChanges();
  };

  async function userSessionAgent(): Promise<void> {
    vi.useRealTimers();
    send = vi.fn().mockReturnValue(true);
    reconnectNow = vi.fn();
    connect = vi.fn((_path: string, o: ReconnectingOptions) => {
      opts = o;
      return { socket: () => null, send, isConnected: () => true, reconnectNow, close: vi.fn() };
    });
    await TestBed.configureTestingModule({
      imports: [VncComponent, TranslateModule.forRoot()],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        {
          provide: ServerService,
          useValue: {
            getById: vi.fn().mockReturnValue(of({ id: 's', name: 'S', hostname: 'h', os: 'Windows 11 Pro', agentVersion: '0.8.99' })),
          },
        },
        { provide: WebSocketService, useValue: { connectReconnecting: connect } },
      ],
    }).compileComponents();
    fixture = TestBed.createComponent(VncComponent);
    comp = fixture.componentInstance;
    fixture.componentRef.setInput('clusterId', 'c1');
    fixture.componentRef.setInput('serverId', 's');
    fixture.detectChanges();
    await vi.waitFor(() => expect(connect).toHaveBeenCalledTimes(1));
    vi.useFakeTimers();
    opts.onOpen?.({ reconnect: false, attempt: 0 });
    fixture.detectChanges();
    deliver(hello());
    paintRaw();
  }

  function signIn(): void {
    const form = q('form.rdp-login') as HTMLFormElement;
    const u = form.querySelector('input[name="username"]') as HTMLInputElement;
    const p = form.querySelector('input[name="password"]') as HTMLInputElement;
    u.value = 'alice';
    u.dispatchEvent(new Event('input'));
    p.value = 'wrong';
    p.dispatchEvent(new Event('input'));
    fixture.detectChanges();
    form.dispatchEvent(new Event('submit', { cancelable: true }));
    fixture.detectChanges();
  }

  /** Open the form, sign in, and let the agent say the sign-in failed: the clock of the Back rule starts here. */
  const failedSignIn = () => {
    comp.openLogin();
    fixture.detectChanges();
    signIn();
    deliver(status({ type: 'rdp_connecting' }));
    deliver(status({ type: 'rdp_error', code: 'auth', message: 'logon failure' }));
  };

  beforeEach(() => {
    FakeImage.pending = [];
    vi.stubGlobal('Image', FakeImage);
    urlApi = URL as unknown as Record<string, unknown>;
    urlApi['createObjectURL'] = vi.fn(() => 'blob:x');
    urlApi['revokeObjectURL'] = vi.fn();
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue({ drawImage: vi.fn() } as unknown as CanvasRenderingContext2D);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    delete urlApi['createObjectURL'];
    delete urlApi['revokeObjectURL'];
  });

  // ───────────────────────── F-QA-5 ─────────────────────────

  describe('"Back to the screen" within the first moments after the sign-in ended', () => {
    it('the margins hold: the wait covers the restarted loop\'s first frame, and the stall deadline is far beyond it', () => {
      expect(BACK_RESUME_WAIT_MS).toBeGreaterThan(RESTART_FIRST_FRAME_MS);
      expect(BACK_RESUME_WAIT_MS).toBeLessThan(DESKTOP_STALL_RECONNECT_MS);
    });

    it('a click before the restarted loop\'s first frame waits for it: no new session when the frame comes', async () => {
      await userSessionAgent();
      failedSignIn();
      advance(100);
      comp.closeLogin();
      fixture.detectChanges();
      expect(q('form.rdp-login')).toBeNull();
      expect(reconnectNow).not.toHaveBeenCalled();
      advance(RESTART_FIRST_FRAME_MS - 100);
      paintRaw(); // the loop that came back
      advance(BACK_RESUME_WAIT_MS * 3);
      expect(reconnectNow).not.toHaveBeenCalled();
    });

    it('with no frame at all (an agent that does not restart its stream) the new session is asked for once, at the end of the wait', async () => {
      await userSessionAgent();
      failedSignIn();
      advance(100);
      comp.closeLogin();
      advance(BACK_RESUME_WAIT_MS - 100 - 1);
      expect(reconnectNow, 'not before the wait is over').not.toHaveBeenCalled();
      advance(1);
      expect(reconnectNow).toHaveBeenCalledTimes(1);
      advance(BACK_RESUME_WAIT_MS * 3);
      expect(reconnectNow, 'once').toHaveBeenCalledTimes(1);
    });

    it('a click on a click: the wait counts from the END of the sign-in, not from the click', async () => {
      await userSessionAgent();
      failedSignIn();
      advance(BACK_RESUME_WAIT_MS - 300); // the user read the error for a while
      comp.closeLogin();
      advance(299);
      expect(reconnectNow).not.toHaveBeenCalled();
      advance(1);
      expect(reconnectNow).toHaveBeenCalledTimes(1);
    });

    it('a click after the wait asks at once (as before this slice)', async () => {
      await userSessionAgent();
      failedSignIn();
      advance(BACK_RESUME_WAIT_MS);
      comp.closeLogin();
      expect(reconnectNow).toHaveBeenCalledTimes(1);
    });

    it('a viewer-side failure (no answer from the agent) is judged the same way', async () => {
      await userSessionAgent();
      comp.openLogin();
      fixture.detectChanges();
      signIn();
      advance(RDP_LOGIN_ACK_TIMEOUT_MS); // no status at all: the viewer gives up
      expect(comp.rdpState()).toBe('error');
      comp.closeLogin();
      expect(reconnectNow, 'waits').not.toHaveBeenCalled();
      advance(BACK_RESUME_WAIT_MS);
      expect(reconnectNow).toHaveBeenCalledTimes(1);
    });

    it('a new sign-in during the wait cancels it: the wait of the first Back asks for nothing', async () => {
      await userSessionAgent();
      failedSignIn();
      comp.closeLogin();
      comp.openLogin();
      fixture.detectChanges();
      signIn(); // a login is under way: the bridge owns the session again
      advance(BACK_RESUME_WAIT_MS * 2);
      expect(comp.rdpState()).toBe('connecting');
      expect(reconnectNow).not.toHaveBeenCalled();
    });

    it('a sign-in that CONNECTS during the wait keeps its bridge session: the late reconnect is not asked for', async () => {
      await userSessionAgent();
      failedSignIn();
      comp.closeLogin();
      advance(100);
      comp.openLogin();
      fixture.detectChanges();
      signIn();
      deliver(status({ type: 'rdp_connecting' }));
      deliver(status({ type: 'rdp_connected', width: 800, height: 600 }));
      expect(comp.rdpState()).toBe('connected');
      expect(comp.loginOpen(), 'the form is gone: only the state tells the wait to stand down').toBe(false);
      advance(BACK_RESUME_WAIT_MS * 2);
      expect(reconnectNow).not.toHaveBeenCalled();
      expect(comp.rdpState()).toBe('connected');
    });

    it('the form opened again during the wait is not pulled away by the late reconnect', async () => {
      await userSessionAgent();
      failedSignIn();
      comp.closeLogin();
      comp.openLogin();
      fixture.detectChanges();
      advance(BACK_RESUME_WAIT_MS * 2);
      expect(q('form.rdp-login')).not.toBeNull();
      expect(reconnectNow).not.toHaveBeenCalled();
    });

    it('a new connection during the wait ends it (the new session starts clean)', async () => {
      await userSessionAgent();
      failedSignIn();
      comp.closeLogin();
      advance(100);
      reopen();
      advance(BACK_RESUME_WAIT_MS * 2);
      expect(reconnectNow).not.toHaveBeenCalled();
    });

    it('a view destroyed during the wait asks for nothing and leaves no timer behind', async () => {
      await userSessionAgent();
      failedSignIn();
      comp.closeLogin();
      fixture.destroy();
      advance(BACK_RESUME_WAIT_MS * 2);
      expect(reconnectNow).not.toHaveBeenCalled();
    });

    it('two failures in a row: the second Back is judged by the second failure, not by the first', async () => {
      await userSessionAgent();
      failedSignIn();
      advance(BACK_RESUME_WAIT_MS * 2);
      paintRaw(); // the loop came back after the first failure
      comp.closeLogin();
      expect(reconnectNow).not.toHaveBeenCalled();
      failedSignIn(); // a second failure: its own clock, and no frame since it
      comp.closeLogin();
      advance(BACK_RESUME_WAIT_MS - 1);
      expect(reconnectNow).not.toHaveBeenCalled();
      advance(1);
      expect(reconnectNow).toHaveBeenCalledTimes(1);
    });
  });

  // ───────────────────────── F-QA-4 ─────────────────────────

  describe('a static desktop (a keep-frame every 5 s) against the 15 s stall watch', () => {
    it('the margin: the longest real gap is a third of the deadline or less', () => {
      expect(LONGEST_REAL_GAP_MS * 2).toBeLessThan(DESKTOP_STALL_RECONNECT_MS);
      expect(KEEP_FRAME_MS * 3).toBeLessThanOrEqual(DESKTOP_STALL_RECONNECT_MS);
    });

    it('ten minutes of keep-frames, 5 s apart, never reconnect', async () => {
      await userSessionAgent();
      for (let t = 0; t < 600_000; t += KEEP_FRAME_MS) {
        vi.advanceTimersByTime(KEEP_FRAME_MS);
        quickPaint();
      }
      expect(reconnectNow).not.toHaveBeenCalled();
    }, 30_000);

    it('the longest gap seen on the real loop (5.5 s), over and over, never reconnects', async () => {
      await userSessionAgent();
      for (let i = 0; i < 100; i++) {
        vi.advanceTimersByTime(LONGEST_REAL_GAP_MS);
        quickPaint();
      }
      expect(reconnectNow).not.toHaveBeenCalled();
    }, 30_000);

    it('the whole story at the real cadence: a failed sign-in, the loop back at once, a Back, minutes of keep-frames', async () => {
      await userSessionAgent();
      advance(2 * KEEP_FRAME_MS);
      paintRaw();
      advance(3_000); // the sign-in fails 3 s after the last keep-frame
      failedSignIn();
      advance(RESTART_FIRST_FRAME_MS);
      paintRaw(); // the restarted loop's first frame (a fresh dedup state: it sends at once)
      comp.closeLogin();
      for (let i = 0; i < 60; i++) {
        vi.advanceTimersByTime(KEEP_FRAME_MS);
        quickPaint();
      }
      expect(reconnectNow, 'a still desktop is a live one').not.toHaveBeenCalled();
      expect(comp.rdpState()).toBe('idle');
    }, 30_000);

    it('a silence just under the deadline is a quiet desktop; at the deadline the stream is taken for dead (once)', async () => {
      await userSessionAgent();
      advance(DESKTOP_STALL_RECONNECT_MS - 1);
      expect(reconnectNow).not.toHaveBeenCalled();
      advance(1);
      expect(reconnectNow).toHaveBeenCalledTimes(1);
      advance(10 * DESKTOP_STALL_RECONNECT_MS);
      expect(reconnectNow, 'one reconnect until a frame is drawn again').toHaveBeenCalledTimes(1);
    });

    it('keep-frames after a silence of 14 s: the watch starts over from each frame', async () => {
      await userSessionAgent();
      for (let i = 0; i < 20; i++) {
        vi.advanceTimersByTime(DESKTOP_STALL_RECONNECT_MS - 1_000);
        quickPaint();
      }
      expect(reconnectNow).not.toHaveBeenCalled();
    }, 30_000);
  });
});
