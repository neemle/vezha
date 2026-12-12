import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { TranslateModule } from '@ngx-translate/core';
import { of } from 'rxjs';
import { VncComponent, BACK_RESUME_WAIT_MS, DESKTOP_STALL_RECONNECT_MS, LEGACY_FIRST_FRAME_TIMEOUT_MS } from './vnc.component';
import { ServerService } from '../../core/api/server.service';
import { WebSocketService, ReconnectingOptions } from '../../core/services/websocket.service';
import en from '../../../../public/assets/i18n/en.json';
import uk from '../../../../public/assets/i18n/uk.json';

/**
 * VEZHA-26 E-VIEW-2 (QA F3, F5): the viewer's defences for the desktop stream of a user-session
 * agent that has the Windows sign-in beside it.
 *
 * F3: a sign-in takes the session over and stops the agent's capture loop. The agent now starts it
 * again when the bridge ends (agent tests: `bridge_resume_tests.rs`), but an agent from before that
 * fix never does, and its 15 s heartbeat keeps the socket's stall watchdog fed, so the viewer
 * showed a frozen frame for ever. The viewer therefore (a) asks for a new session on "Back to the
 * screen" after a failed sign-in when no raw frame has arrived since the sign-in ended, and (b)
 * reconnects when a desktop stream that the agent said it has (`capture: legacy`) delivers no frame
 * for DESKTOP_STALL_RECONNECT_MS, whatever else (heartbeats, statuses) arrives.
 *
 * F5: the "no picture" notice no longer says the agent "may be too old" once the agent has sent a
 * hello.
 *
 * Same harness as `vnc.hello.qa.spec.ts` (fake timers per spec, `Image` as a global).
 */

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

describe('VncComponent: the desktop stream after a sign-in and when it goes silent (VEZHA-26 E-VIEW-2)', () => {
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
  const hello = (capture: 'legacy' | 'none', bridge: 'available' | 'unavailable') =>
    status({ type: 'vnc_hello', v: 1, capture, rdp_bridge: bridge, agent_version: '0.8.99', os: 'windows' });
  const rawFrame = () => new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0xff, 0xd9]).buffer;
  const heartbeat = () => new ArrayBuffer(0);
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
  const advance = (ms: number) => {
    vi.advanceTimersByTime(ms);
    fixture.detectChanges();
  };
  const reopen = () => {
    opts.onOpen?.({ reconnect: true, attempt: 1 });
    fixture.detectChanges();
  };

  async function mount(server: Record<string, unknown>): Promise<void> {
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
        { provide: ServerService, useValue: { getById: vi.fn().mockReturnValue(of({ id: 's', name: 'S', hostname: 'h', ...server })) } },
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
  }
  const mountWindows = () => mount({ os: 'Windows 11 Pro', agentVersion: '0.8.99' });

  /** A user-session agent with its hello and a drawn desktop frame. */
  async function userSessionAgent(): Promise<void> {
    await mountWindows();
    deliver(hello('legacy', 'available'));
    paintRaw();
  }

  /** Fill and submit the sign-in form (the form must be open). */
  function signIn(password = 'wrong'): void {
    const form = q('form.rdp-login') as HTMLFormElement;
    const u = form.querySelector('input[name="username"]') as HTMLInputElement;
    const p = form.querySelector('input[name="password"]') as HTMLInputElement;
    u.value = 'alice';
    u.dispatchEvent(new Event('input'));
    p.value = password;
    p.dispatchEvent(new Event('input'));
    fixture.detectChanges();
    form.dispatchEvent(new Event('submit', { cancelable: true }));
    fixture.detectChanges();
  }

  /** The agent's side of a sign-in that fails: the bridge starts, then says why not. */
  const failedByAgent = () => {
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

  // ───────────────────────── F3: "Back to the screen" after a failed sign-in ─────────────────────────

  describe('"Back to the screen" after a failed sign-in', () => {
    it('an agent that resumed its stream (a raw frame after the failure): the picture is live, no reconnect', async () => {
      await userSessionAgent();
      comp.openLogin();
      fixture.detectChanges();
      signIn();
      failedByAgent();
      paintRaw(); // the capture loop is back
      comp.closeLogin();
      fixture.detectChanges();
      expect(reconnectNow).not.toHaveBeenCalled();
      expect(comp.rdpState()).toBe('idle');
      expect(q('form.rdp-login')).toBeNull();
    });

    it('an agent that did not (heartbeats only): a new session is asked for, once', async () => {
      await userSessionAgent();
      comp.openLogin();
      fixture.detectChanges();
      signIn();
      failedByAgent();
      for (let i = 0; i < 4; i++) {
        advance(15_000);
        deliver(heartbeat());
      }
      expect(reconnectNow).not.toHaveBeenCalled();
      comp.closeLogin();
      fixture.detectChanges();
      expect(reconnectNow).toHaveBeenCalledTimes(1);
    });

    it('a raw frame that was IN FLIGHT when the failure came does not count as the resumed stream', async () => {
      await userSessionAgent();
      comp.openLogin();
      fixture.detectChanges();
      signIn();
      deliver(status({ type: 'rdp_connecting' }));
      paintRaw(); // sent by the old capture loop before it was stopped, delivered after the login
      deliver(status({ type: 'rdp_error', code: 'auth', message: 'logon failure' }));
      comp.closeLogin();
      advance(BACK_RESUME_WAIT_MS); // E-VIEW-3 (QA F-QA-5): an early click waits for the stream to come back
      expect(reconnectNow).toHaveBeenCalledTimes(1);
    });

    it('a sign-in the viewer gave up on itself (no answer, timeout) is judged the same way', async () => {
      await userSessionAgent();
      comp.openLogin();
      fixture.detectChanges();
      signIn();
      advance(60_000 * 2); // no answer at all: the login deadlines end it
      expect(comp.rdpState()).toBe('error');
      comp.closeLogin();
      expect(reconnectNow).toHaveBeenCalledTimes(1);
    });

    it('closing the form without a sign-in attempt never reconnects', async () => {
      await userSessionAgent();
      comp.openLogin();
      fixture.detectChanges();
      comp.closeLogin();
      fixture.detectChanges();
      expect(reconnectNow).not.toHaveBeenCalled();
    });

    it('without a hello (a detected desktop stream with the sign-in offered) the same holds', async () => {
      await mountWindows();
      paintRaw(); // a raw frame from a Windows server: detected as the desktop
      expect(comp.agentCaps()).toBeNull();
      expect(comp.viewerPath()).toBe('legacy');
      comp.openLogin();
      fixture.detectChanges();
      signIn();
      failedByAgent();
      comp.closeLogin();
      advance(BACK_RESUME_WAIT_MS);
      expect(reconnectNow).toHaveBeenCalledTimes(1);
    });

    it('the new connection starts clean: a Back on it does not ask for yet another session', async () => {
      await userSessionAgent();
      comp.openLogin();
      fixture.detectChanges();
      signIn();
      failedByAgent();
      comp.closeLogin();
      advance(BACK_RESUME_WAIT_MS);
      expect(reconnectNow).toHaveBeenCalledTimes(1);
      reopen(); // what the socket does after the reconnect
      comp.openLogin();
      fixture.detectChanges();
      signIn();
      failedByAgent();
      paintRaw();
      comp.closeLogin();
      expect(reconnectNow).toHaveBeenCalledTimes(1);
      // and a failure on the new connection with no frame is judged again
      comp.openLogin();
      fixture.detectChanges();
      signIn();
      failedByAgent();
      comp.closeLogin();
      advance(BACK_RESUME_WAIT_MS);
      expect(reconnectNow).toHaveBeenCalledTimes(2);
    });

    it('a socket that reconnected by itself while the error was on screen: Back does not ask for yet another session', async () => {
      await userSessionAgent();
      comp.openLogin();
      fixture.detectChanges();
      signIn();
      failedByAgent();
      reopen(); // the connection dropped and came back; the error is still shown, the new session streams
      expect(comp.rdpState()).toBe('error');
      comp.closeLogin();
      expect(reconnectNow).not.toHaveBeenCalled();
    });

    it('closing the form again, with no sign-in attempt, does not ask for a session a second time', async () => {
      await userSessionAgent();
      comp.openLogin();
      fixture.detectChanges();
      signIn();
      failedByAgent();
      comp.closeLogin(); // no raw frame since the failure: a new session is asked for (the mock does not reopen)
      advance(BACK_RESUME_WAIT_MS);
      expect(reconnectNow).toHaveBeenCalledTimes(1);
      comp.openLogin();
      fixture.detectChanges();
      comp.closeLogin(); // nothing was attempted this time
      expect(reconnectNow).toHaveBeenCalledTimes(1);
    });

    it('a service (capture none) has no desktop to go back to: no Back button, no reconnect on a failure', async () => {
      await mountWindows();
      deliver(hello('none', 'available'));
      expect(comp.viewerPath()).toBe('rdp');
      signIn();
      failedByAgent();
      advance(10 * DESKTOP_STALL_RECONNECT_MS);
      expect(q('[data-testid="vnc-close-login"]')).toBeNull();
      expect(reconnectNow).not.toHaveBeenCalled();
    });

    it('a connected bridge session that ended: the stream must come back, or Back asks for a session', async () => {
      await userSessionAgent();
      comp.openLogin();
      fixture.detectChanges();
      signIn('right');
      deliver(status({ type: 'rdp_connecting' }));
      deliver(status({ type: 'rdp_connected', width: 800, height: 600 }));
      expect(comp.rdpState()).toBe('connected');
      deliver(status({ type: 'rdp_error', message: 'Remote Desktop connection closed' }));
      expect(comp.rdpState()).toBe('error');
      comp.closeLogin();
      advance(BACK_RESUME_WAIT_MS);
      expect(reconnectNow, 'no raw frame after the bridge ended').toHaveBeenCalledTimes(1);
    });
  });

  // ───────────────────────── F3: a desktop stream that goes silent ─────────────────────────

  describe('a desktop stream that the agent said it has goes silent', () => {
    it('no frame for the stall deadline: reconnect, whatever else arrives', async () => {
      await userSessionAgent();
      for (let i = 0; i < 14; i++) {
        advance(1_000);
        deliver(heartbeat());
      }
      expect(reconnectNow).not.toHaveBeenCalled();
      advance(1_000);
      expect(reconnectNow).toHaveBeenCalledTimes(1);
    });

    it('the deadline is exactly DESKTOP_STALL_RECONNECT_MS', async () => {
      await userSessionAgent();
      advance(DESKTOP_STALL_RECONNECT_MS - 1);
      expect(reconnectNow).not.toHaveBeenCalled();
      advance(1);
      expect(reconnectNow).toHaveBeenCalledTimes(1);
      expect(DESKTOP_STALL_RECONNECT_MS).toBe(15_000);
    });

    it('every drawn frame moves the deadline; status messages and heartbeats do not', async () => {
      await userSessionAgent();
      for (let i = 0; i < 10; i++) {
        advance(10_000);
        deliver(status({ type: 'rdp_error', message: 'noise' })); // not a frame
        deliver(heartbeat());
        paintRaw();
      }
      expect(reconnectNow).not.toHaveBeenCalled();
      advance(DESKTOP_STALL_RECONNECT_MS);
      expect(reconnectNow).toHaveBeenCalledTimes(1);
    });

    it('reconnects once, not every 15 s: nothing re-arms it until a frame is drawn again', async () => {
      await userSessionAgent();
      advance(10 * DESKTOP_STALL_RECONNECT_MS);
      expect(reconnectNow).toHaveBeenCalledTimes(1);
    });

    it('not armed before the first frame: a stream that never started has its notice instead', async () => {
      await mountWindows();
      deliver(hello('legacy', 'available'));
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS + 1_000);
      expect(comp.frameProblem()).toBe('no_frame_legacy');
      advance(10 * DESKTOP_STALL_RECONNECT_MS);
      expect(reconnectNow).not.toHaveBeenCalled();
    });

    it('not armed without a hello that says capture legacy (no promise was made)', async () => {
      await mountWindows();
      paintRaw(); // detected desktop, no hello
      advance(10 * DESKTOP_STALL_RECONNECT_MS);
      expect(reconnectNow).not.toHaveBeenCalled();
      // and a bridge-only agent that streams nothing never stalls
      TestBed.resetTestingModule();
      await mountWindows();
      deliver(hello('none', 'available'));
      advance(10 * DESKTOP_STALL_RECONNECT_MS);
      expect(reconnectNow).not.toHaveBeenCalled();
    });

    it('not while a sign-in is under way or a bridge session is up', async () => {
      await userSessionAgent();
      comp.openLogin();
      fixture.detectChanges();
      signIn('right');
      expect(comp.rdpState()).toBe('connecting');
      advance(10 * DESKTOP_STALL_RECONNECT_MS);
      deliver(status({ type: 'rdp_connecting' }));
      deliver(status({ type: 'rdp_connected', width: 800, height: 600 }));
      deliver(new Uint8Array([0x01, 0xff, 0xd8, 0xff, 0xd9]).buffer); // a bridge frame
      decodeAll();
      advance(10 * DESKTOP_STALL_RECONNECT_MS);
      expect(reconnectNow).not.toHaveBeenCalled();
    });

    it('the timer dies with the connection: a dropped socket and a destroyed view leave nothing pending', async () => {
      await userSessionAgent();
      opts.onReconnecting?.({ reason: 'close', idleMs: 0, delayMs: 1_000, attempt: 1 });
      advance(10 * DESKTOP_STALL_RECONNECT_MS);
      expect(reconnectNow).not.toHaveBeenCalled();

      // a new connection that draws a frame arms it again, and destroying the view clears it
      reopen();
      deliver(hello('legacy', 'available'));
      paintRaw();
      fixture.destroy();
      expect(vi.getTimerCount(), 'nothing is left pending by a destroyed view').toBe(0);
      advance(10 * DESKTOP_STALL_RECONNECT_MS);
      expect(reconnectNow).not.toHaveBeenCalled();
      expect(vi.getTimerCount()).toBe(0);
    });

    it('a failed sign-in whose stream does not come back is caught by Back, and by the deadline when nobody clicks', async () => {
      await userSessionAgent();
      comp.openLogin();
      fixture.detectChanges();
      signIn();
      failedByAgent();
      // the user reads the error and walks away: the stream is expected to resume, the deadline of
      // the last frame is NOT running (the sign-in reset it), so only Back asks for a new session
      advance(10 * DESKTOP_STALL_RECONNECT_MS);
      expect(reconnectNow).not.toHaveBeenCalled();
      comp.closeLogin();
      expect(reconnectNow).toHaveBeenCalledTimes(1);
    });

    it('a resumed stream that dies again is caught by the deadline', async () => {
      await userSessionAgent();
      comp.openLogin();
      fixture.detectChanges();
      signIn();
      failedByAgent();
      paintRaw(); // the capture loop is back...
      comp.closeLogin();
      advance(DESKTOP_STALL_RECONNECT_MS); // ...and dies
      expect(reconnectNow).toHaveBeenCalledTimes(1);
    });
  });

  // ───────────────────────── F5: the "no picture" notice ─────────────────────────

  describe('the "no picture" notice (QA F5)', () => {
    it('an agent that sent its hello is not told it may be too old: the notice says what the agent reported', async () => {
      await mountWindows();
      deliver(hello('legacy', 'available'));
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS + 1_000);
      expect(comp.frameProblem()).toBe('no_frame_legacy');
      const box = q('[data-testid="vnc-no-frame"]') as HTMLElement;
      expect(box.textContent).toContain('vnc.noFrameLegacyReported');
      expect(box.textContent).not.toMatch(/vnc\.noFrameLegacy(?!Reported)/);
      expect(q('[data-testid="vnc-no-frame-reported"]')).not.toBeNull();
    });

    it('an agent with no hello keeps the notice that names its age (nothing else is known)', async () => {
      await mount({ os: 'linux', agentVersion: '0.8.99' });
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS + 1_000);
      expect(comp.frameProblem()).toBe('no_frame_legacy');
      const box = q('[data-testid="vnc-no-frame"]') as HTMLElement;
      expect(box.textContent).toContain('vnc.noFrameLegacy');
      expect(box.textContent).not.toContain('vnc.noFrameLegacyReported');
    });

    it('the notice of a connected bridge that paints nothing never blamed the agent version (unchanged)', async () => {
      await mountWindows();
      deliver(hello('none', 'available'));
      signIn('right');
      deliver(status({ type: 'rdp_connecting' }));
      deliver(status({ type: 'rdp_connected', width: 800, height: 600 }));
      advance(13_000);
      expect(comp.frameProblem()).toBe('no_frame_rdp');
      const box = q('[data-testid="vnc-no-frame"]') as HTMLElement;
      expect(box.textContent).toContain('vnc.noFrameRdp');
    });

    it.each([
      ['en', en as { vnc: Record<string, string> }],
      ['uk', uk as { vnc: Record<string, string> }],
    ])('the %s text exists, does not say the agent is old and does not tell to install', (_name, locale) => {
      const reported = locale.vnc['noFrameLegacyReported'];
      expect(typeof reported).toBe('string');
      expect(reported.length).toBeGreaterThan(40);
      expect(reported).not.toMatch(/too old|vezha-agent install|застар/i);
    });

    it('the English text says what the hello told: it streams the screen; locked, no graphical session, capture failure', () => {
      const text = (en as { vnc: Record<string, string> }).vnc['noFrameLegacyReported'];
      expect(text).toMatch(/reported that it streams the screen/);
      expect(text).toMatch(/locked/);
      expect(text).toMatch(/graphical session/);
      expect(text).toMatch(/Reconnect/);
    });
  });
});
