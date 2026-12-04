import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { TranslateModule } from '@ngx-translate/core';
import { of } from 'rxjs';
import {
  VncComponent,
  RDP_FIRST_FRAME_TIMEOUT_MS,
  VNC_PROBE_RETRY_MS,
  LEGACY_FIRST_FRAME_TIMEOUT_MS,
  RDP_LOGIN_ACK_TIMEOUT_MS,
  RDP_CONNECT_TIMEOUT_MS,
  VNC_MONITOR_TICK_MS,
  BLACK_SAMPLE_INTERVAL_MS,
  BLACK_SAMPLES_FOR_HINT,
  frameLooksBlack,
  isWindowsOs,
} from './vnc.component';
import { ServerService } from '../../core/api/server.service';
import { WebSocketService, ReconnectingOptions } from '../../core/services/websocket.service';
import en from '../../../../public/assets/i18n/en.json';
import uk from '../../../../public/assets/i18n/uk.json';

/**
 * VEZHA-26 R4v-2: a black canvas never stays silent. States covered: a Remote Desktop session
 * that connects but paints nothing (G4b), the legacy stream that sends no frame (G4b), a server
 * without `os` (G4c: the first message of the agent decides, both modes are offered until then),
 * frames that are uniformly black (G4d) and the diagnostic line (G4e).
 *
 * Fake timers are installed per spec and restored in afterEach; `Image` and the object-URL
 * functions are replaced as globals (never a shared module) and restored too.
 */

/** Stand-in for the browser `Image`: decoding finishes when the spec says so. */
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

/** A 32x32 RGBA block of one colour. */
const block = (r: number, g: number, b: number, n = 1024): Uint8ClampedArray => {
  const out = new Uint8ClampedArray(n * 4);
  for (let i = 0; i < n; i++) out.set([r, g, b, 255], i * 4);
  return out;
};

describe('frameLooksBlack (VEZHA-26 R4v-2, G4d)', () => {
  it('pure black is black; an empty block is not (nothing measured)', () => {
    expect(frameLooksBlack(block(0, 0, 0))).toBe(true);
    expect(frameLooksBlack(new Uint8ClampedArray(0))).toBe(false);
    expect(frameLooksBlack(new Uint8ClampedArray(3))).toBe(false); // less than one pixel
  });

  it('near-black noise stays black, a dark grey desktop is not', () => {
    expect(frameLooksBlack(block(2, 2, 2))).toBe(true);
    expect(frameLooksBlack(block(3, 3, 3))).toBe(false); // mean luma 3 >= 2.5
    expect(frameLooksBlack(block(30, 30, 30))).toBe(false);
    expect(frameLooksBlack(block(255, 255, 255))).toBe(false);
  });

  it('one bright pixel in a black block breaks it (peak), a faint one does not', () => {
    const faint = block(0, 0, 0);
    faint.set([31, 31, 31, 255], 100 * 4); // luma 31 < 32
    expect(frameLooksBlack(faint)).toBe(true);
    const bright = block(0, 0, 0);
    bright.set([40, 40, 40, 255], 100 * 4); // luma 40 >= 32 though the mean is tiny
    expect(frameLooksBlack(bright)).toBe(false);
  });

  it('weights the colour channels as luma (green counts most, blue least) and ignores alpha', () => {
    expect(frameLooksBlack(block(0, 4, 0))).toBe(false); // luma 2.86 >= 2.5
    expect(frameLooksBlack(block(0, 0, 30))).toBe(true); // luma 2.17 < 2.5 and 2.17 < 32
    const transparent = block(0, 0, 0);
    for (let i = 3; i < transparent.length; i += 4) transparent[i] = 0;
    expect(frameLooksBlack(transparent)).toBe(true);
    expect(frameLooksBlack(block(200, 0, 0))).toBe(false);
  });
});

describe('isWindowsOs (VEZHA-26 R4v-2, G4c)', () => {
  it('names Windows in the shapes the agent and the host report', () => {
    for (const os of ['windows', 'Windows 11 Pro', 'WINDOWS', 'win32', 'Microsoft Windows Server 2022', 'win']) {
      expect(isWindowsOs(os), os).toBe(true);
    }
  });

  it('is not fooled by Darwin (macOS), empty, missing or look-alike names', () => {
    for (const os of ['darwin', 'Darwin 24.1.0', 'macos', 'linux', 'Ubuntu 24.04', '', '  ', 'wine', 'twin', 'awing']) {
      expect(isWindowsOs(os), os).toBe(false);
    }
    expect(isWindowsOs(null)).toBe(false);
    expect(isWindowsOs(undefined)).toBe(false);
  });
});

describe('VncComponent first frame, black screen, unknown os, diagnostics (VEZHA-26 R4v-2)', () => {
  let fixture: ComponentFixture<VncComponent>;
  let comp: VncComponent;
  let opts: ReconnectingOptions;
  let connect: ReturnType<typeof vi.fn>;
  let send: ReturnType<typeof vi.fn>;
  let reconnectNow: ReturnType<typeof vi.fn>;
  let urlApi: Record<string, unknown>;

  const el = () => fixture.nativeElement as HTMLElement;
  const q = (sel: string) => el().querySelector(sel);
  const text = (sel: string) => (q(sel)?.textContent ?? '').replace(/\s+/g, ' ').trim();

  const tagged = (tag: number, body: string | Uint8Array): ArrayBuffer => {
    const bytes = typeof body === 'string' ? new TextEncoder().encode(body) : body;
    const out = new Uint8Array(1 + bytes.length);
    out[0] = tag;
    out.set(bytes, 1);
    return out.buffer;
  };
  const status = (obj: Record<string, unknown>) => tagged(0x03, JSON.stringify(obj));
  const bridgeFrame = () => tagged(0x01, new Uint8Array([0xff, 0xd8, 0xff, 0xd9]));
  const legacyJpeg = () => new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0xff, 0xd9]).buffer;
  const deliver = (data: ArrayBuffer) => {
    opts.onMessage?.({ data } as MessageEvent);
    fixture.detectChanges();
  };
  /** Finish decoding every image that is waiting: the frame lands on the canvas. */
  const decodeAll = () => {
    const list = FakeImage.pending.splice(0);
    for (const img of list) img.onload?.();
    fixture.detectChanges();
  };
  /** A bridge frame that reaches the canvas. */
  const paintBridgeFrame = () => {
    deliver(bridgeFrame());
    decodeAll();
  };
  const paintLegacyFrame = () => {
    deliver(legacyJpeg());
    decodeAll();
  };
  const advance = (ms: number) => {
    vi.advanceTimersByTime(ms);
    fixture.detectChanges();
  };

  const login = (user = 'alice', pass = 'pw-r4v2') => {
    const form = q('form.rdp-login') as HTMLFormElement;
    const u = form.querySelector('input[name="username"]') as HTMLInputElement;
    const p = form.querySelector('input[name="password"]') as HTMLInputElement;
    u.value = user;
    u.dispatchEvent(new Event('input'));
    p.value = pass;
    p.dispatchEvent(new Event('input'));
    fixture.detectChanges();
    form.dispatchEvent(new Event('submit', { cancelable: true }));
    fixture.detectChanges();
  };
  const sentTypes = (): string[] =>
    send.mock.calls
      .map((c) => c[0] as Uint8Array)
      .filter((b) => b.length > 0 && b[0] === 0x7b)
      .map((b) => (JSON.parse(new TextDecoder().decode(b)) as { type: string }).type);

  /** Mount the viewer for a server, with fake timers installed BEFORE the socket opens. */
  async function mount(server: Record<string, unknown>): Promise<void> {
    vi.useRealTimers(); // a second mount in one spec starts from real timers (the waitFor below needs them)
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

  const mountWindows = () => mount({ os: 'Windows 11 Pro', agentVersion: '1.9.0' });
  /** Windows login that reaches `rdp_connected`. */
  const connectRdp = () => {
    login();
    deliver(status({ type: 'rdp_connecting' }));
    deliver(status({ type: 'rdp_connected' }));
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

  // ───────────────────────────── G4b: Remote Desktop connected, no picture ─────────────────────────────

  describe('G4b: Remote Desktop session that connects but never paints', () => {
    beforeEach(async () => {
      await mountWindows();
    });

    it('the deadline is exactly RDP_FIRST_FRAME_TIMEOUT_MS after rdp_connected, then a role=alert notice with a retry', () => {
      connectRdp();
      expect(comp.frameProblem()).toBe('none');
      expect(q('[data-testid="vnc-no-frame"]')).toBeNull();
      advance(RDP_FIRST_FRAME_TIMEOUT_MS - 1);
      expect(comp.frameProblem()).toBe('none');
      advance(1);
      expect(comp.frameProblem()).toBe('no_frame_rdp');
      const box = q('[data-testid="vnc-no-frame"]')!;
      expect(box).not.toBeNull();
      expect(box.getAttribute('role')).toBe('alert');
      expect(box.getAttribute('data-problem')).toBe('no_frame_rdp');
      expect(box.textContent).toContain('vnc.noFrameTitle');
      expect(box.textContent).toContain('vnc.noFrameRdp');
      expect(box.textContent).not.toContain('vnc.noFrameLegacy');
      expect(q('[data-testid="vnc-retry"]')).not.toBeNull();
      // the desktop is up: the canvas is shown (not hidden behind a form) and no login form returns
      expect(q('canvas.vnc-canvas')!.classList.contains('vnc-hidden')).toBe(false);
      expect(q('form.rdp-login')).toBeNull();
    });

    it('the first-frame deadline sits between the agent paint time and the connect deadline', () => {
      expect(RDP_FIRST_FRAME_TIMEOUT_MS).toBeGreaterThanOrEqual(10_000);
      expect(RDP_FIRST_FRAME_TIMEOUT_MS).toBeLessThanOrEqual(15_000);
      expect(RDP_FIRST_FRAME_TIMEOUT_MS).toBeLessThan(RDP_CONNECT_TIMEOUT_MS);
    });

    it('a drawn frame before the deadline cancels it for good', () => {
      connectRdp();
      advance(RDP_FIRST_FRAME_TIMEOUT_MS - 1000);
      paintBridgeFrame();
      expect(comp.hasFrame()).toBe(true);
      advance(RDP_FIRST_FRAME_TIMEOUT_MS * 3);
      expect(comp.frameProblem()).toBe('none');
      expect(q('[data-testid="vnc-no-frame"]')).toBeNull();
    });

    it('a frame that arrives but never decodes does not count: the deadline still fires and the decode error is shown', () => {
      connectRdp();
      deliver(bridgeFrame());
      const bad = FakeImage.pending.splice(0);
      for (const img of bad) img.onerror?.();
      fixture.detectChanges();
      expect(comp.hasFrame()).toBe(false);
      expect(comp.decodeErrors()).toBe(1);
      expect(text('[data-testid="vnc-diag-decode"]')).toContain('1');
      advance(RDP_FIRST_FRAME_TIMEOUT_MS);
      expect(comp.frameProblem()).toBe('no_frame_rdp');
      expect(urlApi['revokeObjectURL']).toHaveBeenCalled(); // the object URL of the bad frame is released
    });

    it('a late frame after the notice clears it (the picture wins)', () => {
      connectRdp();
      advance(RDP_FIRST_FRAME_TIMEOUT_MS);
      expect(comp.frameProblem()).toBe('no_frame_rdp');
      paintBridgeFrame();
      expect(comp.frameProblem()).toBe('none');
      expect(q('[data-testid="vnc-no-frame"]')).toBeNull();
    });

    it('a picture that was already drawn before the connect status leaves no deadline behind', () => {
      login();
      paintBridgeFrame(); // the agent painted first, the status follows
      expect(comp.hasFrame()).toBe(true);
      deliver(status({ type: 'rdp_connected' }));
      advance(RDP_FIRST_FRAME_TIMEOUT_MS * 2);
      expect(comp.frameProblem()).toBe('none');
      expect(q('[data-testid="vnc-no-frame"]')).toBeNull();
    });

    it('no deadline runs during the login: the login deadlines own that phase', () => {
      login();
      deliver(status({ type: 'rdp_connecting' }));
      advance(RDP_FIRST_FRAME_TIMEOUT_MS * 2);
      expect(comp.frameProblem()).toBe('none');
      advance(RDP_CONNECT_TIMEOUT_MS);
      expect(comp.rdpProblem()).toBe('timeout');
      expect(comp.frameProblem()).toBe('none');
    });

    it('an rdp_error after the connect (or a failed login) leaves no picture deadline behind', () => {
      connectRdp();
      deliver(status({ type: 'rdp_error', message: 'The session ended' }));
      expect(comp.rdpState()).toBe('error');
      advance(RDP_FIRST_FRAME_TIMEOUT_MS * 2);
      expect(comp.frameProblem()).toBe('none');
      expect(vi.getTimerCount()).toBe(0);
    });

    it('a reconnect drops the notice and the deadline: the session is new and needs a new login', () => {
      connectRdp();
      advance(RDP_FIRST_FRAME_TIMEOUT_MS);
      expect(comp.frameProblem()).toBe('no_frame_rdp');
      opts.onOpen?.({ reconnect: true, attempt: 1 });
      fixture.detectChanges();
      expect(comp.frameProblem()).toBe('none');
      expect(comp.rdpState()).toBe('idle');
      expect(q('form.rdp-login')).not.toBeNull();
      advance(RDP_FIRST_FRAME_TIMEOUT_MS * 2);
      expect(comp.frameProblem()).toBe('none'); // a bridge session arms nothing before its login
    });

    it('while the socket is down no picture is expected: the deadline is cancelled', () => {
      connectRdp();
      opts.onReconnecting?.({ attempt: 1 } as never);
      advance(RDP_FIRST_FRAME_TIMEOUT_MS * 2);
      expect(comp.frameProblem()).toBe('none');
    });

    it('the Reconnect button asks the connection for a fresh session', () => {
      connectRdp();
      advance(RDP_FIRST_FRAME_TIMEOUT_MS);
      (q('[data-testid="vnc-retry"]') as HTMLButtonElement).click();
      expect(reconnectNow).toHaveBeenCalledTimes(1);
    });

    it('the status region says "waiting" between the connect and the first picture, and nothing after it', () => {
      connectRdp();
      expect(comp.liveState()).toBe('waiting');
      expect(q('[data-testid="vnc-waiting"]')).not.toBeNull();
      paintBridgeFrame();
      expect(comp.liveState()).toBeNull();
      expect(q('[data-testid="vnc-waiting"]')).toBeNull();
    });

    it('no "waiting" text during the login form or after a login error', () => {
      expect(comp.liveState()).toBeNull(); // the form is the message
      login();
      expect(comp.liveState()).toBeNull();
      deliver(status({ type: 'rdp_error', message: 'bad password' }));
      expect(comp.liveState()).toBeNull();
    });

    it('destroying the view stops the monitor and the deadline: no timer is left', () => {
      connectRdp();
      advance(1); // the focus timer of the connect
      paintBridgeFrame(); // starts the monitor
      expect(vi.getTimerCount()).toBeGreaterThan(0);
      fixture.destroy();
      expect(vi.getTimerCount()).toBe(0);
    });

    it('a FIRST image that finishes decoding after the view is gone starts no monitor', () => {
      connectRdp();
      advance(1);
      deliver(bridgeFrame()); // the decode is still pending: no frame has been drawn yet
      expect(comp.hasFrame()).toBe(false);
      fixture.destroy();
      expect(vi.getTimerCount()).toBe(0);
      decodeAll(); // the image finishes after the view is gone
      expect(comp.hasFrame()).toBe(false);
      expect(vi.getTimerCount()).toBe(0);
    });
  });

  // ───────────────────────────── G4b: legacy stream ─────────────────────────────

  describe('G4b: legacy stream (a non-Windows server) that sends no frame', () => {
    beforeEach(async () => {
      await mount({ os: 'linux', agentVersion: '1.9.0' });
    });

    it('no frame within LEGACY_FIRST_FRAME_TIMEOUT_MS of the socket opening shows the legacy notice, with a retry', () => {
      expect(comp.viewerPath()).toBe('legacy');
      expect(comp.liveState()).toBe('waiting');
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS - 1);
      expect(comp.frameProblem()).toBe('none');
      advance(1);
      expect(comp.frameProblem()).toBe('no_frame_legacy');
      const box = q('[data-testid="vnc-no-frame"]')!;
      expect(box.getAttribute('role')).toBe('alert');
      expect(box.textContent).toContain('vnc.noFrameLegacy');
      expect(q('[data-testid="vnc-retry"]')).not.toBeNull();
      expect(q('form.rdp-login')).toBeNull(); // a Linux server has no Windows login
      expect(comp.liveState()).toBeNull();
    });

    it('the legacy deadline is a bit shorter than the Remote Desktop one (frames start at once)', () => {
      expect(LEGACY_FIRST_FRAME_TIMEOUT_MS).toBeGreaterThanOrEqual(5_000);
      expect(LEGACY_FIRST_FRAME_TIMEOUT_MS).toBeLessThanOrEqual(RDP_FIRST_FRAME_TIMEOUT_MS);
    });

    it('a decoded frame cancels the deadline; raw frames are drawn as before', () => {
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS - 500);
      paintLegacyFrame();
      expect(urlApi['createObjectURL']).toHaveBeenCalledTimes(1);
      expect(comp.hasFrame()).toBe(true);
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS * 3);
      expect(comp.frameProblem()).toBe('none');
      expect(comp.liveState()).toBeNull();
    });

    it('a late frame clears the notice', () => {
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS);
      expect(comp.frameProblem()).toBe('no_frame_legacy');
      paintLegacyFrame();
      expect(comp.frameProblem()).toBe('none');
    });

    it('a reconnect BEFORE any notice starts the deadline again from the new connection', () => {
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS - 1000);
      opts.onOpen?.({ reconnect: true, attempt: 1 });
      fixture.detectChanges();
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS - 1);
      expect(comp.frameProblem()).toBe('none');
      advance(1);
      expect(comp.frameProblem()).toBe('no_frame_legacy');
    });

    it('a reconnect AFTER the notice keeps it (a silent agent must not make it flicker); the first frame clears it', () => {
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS);
      expect(comp.frameProblem()).toBe('no_frame_legacy');
      for (let i = 0; i < 3; i++) {
        opts.onOpen?.({ reconnect: true, attempt: 1 });
        fixture.detectChanges();
        expect(comp.frameProblem()).toBe('no_frame_legacy');
        expect(q('[data-testid="vnc-no-frame"]')).not.toBeNull();
        advance(LEGACY_FIRST_FRAME_TIMEOUT_MS * 2);
        expect(comp.frameProblem()).toBe('no_frame_legacy');
      }
      expect(vi.getTimerCount()).toBe(0); // nothing re-armed: the notice stands
      paintLegacyFrame();
      expect(comp.frameProblem()).toBe('none');
    });

    it('a reconnect after frames were drawn resets the picture state of the old session', () => {
      paintLegacyFrame();
      expect(comp.hasFrame()).toBe(true);
      expect(vi.getTimerCount()).toBeGreaterThan(0); // the monitor
      opts.onOpen?.({ reconnect: true, attempt: 1 });
      fixture.detectChanges();
      expect(comp.hasFrame()).toBe(false);
      expect(comp.lastFrameAgeS()).toBeNull();
      expect(comp.framesShown()).toBe(0);
      expect(text('[data-testid="vnc-diag-frame"]')).toContain('vnc.diagNoFrame');
    });

    it('while the socket is down no notice is raised, and a session end or revocation stops everything', () => {
      opts.onReconnecting?.({ attempt: 1 } as never);
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS * 2);
      expect(comp.frameProblem()).toBe('none');
      paintLegacyFrame();
      opts.onSessionEnded?.();
      expect(vi.getTimerCount()).toBe(0);
      expect(comp.hasFrame()).toBe(false);
    });

    it('a revocation clears the picture state too', () => {
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS);
      expect(comp.frameProblem()).toBe('no_frame_legacy');
      opts.onRevoked?.();
      fixture.detectChanges();
      expect(comp.frameProblem()).toBe('none');
      expect(vi.getTimerCount()).toBe(0);
    });

    it('keeps the short stale threshold and the default first-byte reconnect (frames are constant)', () => {
      expect(opts.staleThresholdMs).toBe(15_000);
      expect('firstByteTimeoutMs' in opts).toBe(false);
    });

    it('a non-JPEG message on the legacy path is still handed to the decoder (the path never guesses)', () => {
      deliver(new Uint8Array([0x03, 0x7b, 0x7d]).buffer);
      expect(urlApi['createObjectURL']).toHaveBeenCalledTimes(1);
    });
  });

  // ───────────────────────────── G4c: unknown os ─────────────────────────────

  describe('G4c: a server that does not report its os', () => {
    for (const os of ['', '   ', undefined, null]) {
      it(`os ${JSON.stringify(os)} is "unknown", not silently the legacy stream`, async () => {
        await mount({ os });
        expect(comp.viewerPath()).toBe('unknown');
        expect(comp.pathSource()).toBe('none');
        expect(comp.liveState()).toBe('waiting');
        expect(text('[data-testid="vnc-live"]')).toContain('vnc.waitingForFrame');
      });
    }

    it('a missing os field (not even a key) is unknown as well', async () => {
      await mount({});
      expect(comp.viewerPath()).toBe('unknown');
    });

    it('first message is a raw JPEG: the legacy path is decided and the frame is drawn', async () => {
      await mount({ os: '' });
      paintLegacyFrame();
      expect(comp.viewerPath()).toBe('legacy');
      expect(comp.detectedPath()).toBe('legacy');
      expect(comp.pathSource()).toBe('detected');
      expect(urlApi['createObjectURL']).toHaveBeenCalledTimes(1);
      expect(comp.hasFrame()).toBe(true);
      expect(q('form.rdp-login')).toBeNull();
      expect(q('canvas.vnc-canvas')!.classList.contains('vnc-hidden')).toBe(false);
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS * 2);
      expect(comp.frameProblem()).toBe('none');
      expect(text('[data-testid="vnc-diag-path"]')).toContain('vnc.pathLegacy');
      expect(text('[data-testid="vnc-diag-path"]')).toContain('vnc.diagDetected');
    });

    it('first message is a bridge status: the Remote Desktop path is decided, the login form shows, no picture deadline', async () => {
      await mount({ os: '' });
      deliver(status({ type: 'mic_close' }));
      expect(comp.viewerPath()).toBe('rdp');
      expect(comp.pathSource()).toBe('detected');
      expect(q('form.rdp-login')).not.toBeNull();
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS * 3);
      expect(comp.frameProblem()).toBe('none'); // a bridge agent needs no picture before its login
    });

    it('each bridge tag (frame 0x01, audio 0x02, status 0x03) decides the Remote Desktop path', async () => {
      for (const tag of [0x01, 0x02, 0x03]) {
        TestBed.resetTestingModule();
        await mount({ os: '' });
        deliver(tagged(tag, new Uint8Array([1, 2, 3, 4, 5, 6, 7])));
        expect(comp.detectedPath(), `tag ${tag}`).toBe('rdp');
      }
    });

    it('a byte that belongs to neither protocol decides nothing', async () => {
      await mount({ os: '' });
      for (const tag of [0x00, 0x04, 0x7b, 0xfe]) deliver(new Uint8Array([tag, 1, 2]).buffer);
      expect(comp.viewerPath()).toBe('unknown');
      expect(comp.detectedPath()).toBeNull();
      expect(urlApi['createObjectURL']).not.toHaveBeenCalled();
    });

    it('an empty heartbeat frame decides nothing', async () => {
      await mount({ os: '' });
      deliver(new ArrayBuffer(0));
      expect(comp.viewerPath()).toBe('unknown');
    });

    it('silence: after LEGACY_FIRST_FRAME_TIMEOUT_MS the notice appears AND the login is offered (both modes)', async () => {
      await mount({ os: '' });
      expect(q('form.rdp-login')).toBeNull(); // no flash of a Windows form for a Linux server that is about to stream
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS - 1);
      expect(comp.frameProblem()).toBe('none');
      advance(1);
      expect(comp.frameProblem()).toBe('no_frame_unknown');
      const box = q('[data-testid="vnc-no-frame"]')!;
      expect(box.getAttribute('role')).toBe('alert');
      expect(box.textContent).toContain('vnc.noFrameUnknown');
      expect(q('form.rdp-login')).not.toBeNull();
      expect(q('[data-testid="vnc-retry"]')).not.toBeNull();
      expect(q('canvas.vnc-canvas')!.classList.contains('vnc-hidden')).toBe(true); // the form replaces the black canvas
      expect(comp.liveState()).toBeNull();
    });

    it('after the silence a raw frame still arrives: the legacy path wins and the form goes', async () => {
      await mount({ os: '' });
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS);
      expect(q('form.rdp-login')).not.toBeNull();
      paintLegacyFrame();
      expect(comp.viewerPath()).toBe('legacy');
      expect(comp.frameProblem()).toBe('none');
      expect(q('form.rdp-login')).toBeNull();
      expect(q('canvas.vnc-canvas')!.classList.contains('vnc-hidden')).toBe(false);
    });

    it('the offered login works: rdp_login is sent, the ack decides the bridge path, the desktop paints', async () => {
      await mount({ os: '' });
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS);
      login();
      expect(sentTypes()).toContain('rdp_login');
      expect(comp.rdpState()).toBe('connecting');
      expect(comp.frameProblem()).toBe('none'); // the login owns the wait now
      expect(q('form.rdp-login')).not.toBeNull();
      deliver(status({ type: 'rdp_connecting' }));
      expect(comp.viewerPath()).toBe('rdp');
      deliver(status({ type: 'rdp_connected' }));
      paintBridgeFrame();
      expect(comp.rdpState()).toBe('connected');
      expect(q('form.rdp-login')).toBeNull();
      expect(q('canvas.vnc-canvas')!.classList.contains('vnc-hidden')).toBe(false);
      expect(q('.rdp-toolbar')).not.toBeNull();
    });

    it('the offered login that nobody answers ends with the login message, the form stays, and no picture notice', async () => {
      await mount({ os: '' });
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS);
      login();
      advance(RDP_LOGIN_ACK_TIMEOUT_MS);
      expect(comp.rdpProblem()).toBe('no_ack');
      expect(q('[data-testid="rdp-no-ack"]')).not.toBeNull();
      expect(q('form.rdp-login')).not.toBeNull();
      expect(comp.frameProblem()).toBe('none');
    });

    it('a login sent to an agent that turns out to stream raw frames: the login is over and the frames show', async () => {
      await mount({ os: '' });
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS);
      login();
      expect(comp.rdpState()).toBe('connecting');
      paintLegacyFrame();
      expect(comp.viewerPath()).toBe('legacy');
      expect(comp.rdpState()).toBe('idle');
      expect(comp.rdpProblem()).toBe('none');
      expect(vi.getTimerCount()).toBeGreaterThan(0); // only the monitor of the picture
      advance(RDP_CONNECT_TIMEOUT_MS * 2);
      expect(comp.rdpProblem()).toBe('none'); // the login deadlines were cancelled
      expect(q('form.rdp-login')).toBeNull();
    });

    it('does not take the short legacy stale threshold, and no first-byte reconnect loop for a silent agent', async () => {
      await mount({ os: '' });
      expect(opts.staleThresholdMs).toBe(120_000);
      expect(opts.firstByteTimeoutMs).toBe(0);
    });

    it('a Windows server also opts out of the first-byte reconnect (a service agent sends nothing before the login)', async () => {
      await mountWindows();
      expect(opts.firstByteTimeoutMs).toBe(0);
      expect(opts.staleThresholdMs).toBe(120_000);
    });

    it('a reconnect of an unknown server before the notice restarts the silence deadline', async () => {
      await mount({ os: '' });
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS - 1000);
      opts.onOpen?.({ reconnect: true, attempt: 1 });
      fixture.detectChanges();
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS - 1);
      expect(comp.frameProblem()).toBe('none');
      advance(1);
      expect(comp.frameProblem()).toBe('no_frame_unknown');
    });

    it('a reconnect after the notice keeps both the notice and the offered login', async () => {
      await mount({ os: '' });
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS);
      opts.onOpen?.({ reconnect: true, attempt: 1 });
      fixture.detectChanges();
      expect(comp.frameProblem()).toBe('no_frame_unknown');
      expect(q('form.rdp-login')).not.toBeNull();
      expect(q('[data-testid="vnc-no-frame"]')).not.toBeNull();
    });

    it('a reconnect after the notice and then a bridge message: the notice goes with the path decision', async () => {
      await mount({ os: '' });
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS);
      opts.onOpen?.({ reconnect: true, attempt: 1 });
      deliver(status({ type: 'mic_close' }));
      expect(comp.viewerPath()).toBe('rdp');
      expect(comp.frameProblem()).toBe('none');
    });

    it('a reconnect after the path was detected as bridge arms no deadline', async () => {
      await mount({ os: '' });
      deliver(status({ type: 'mic_close' }));
      opts.onOpen?.({ reconnect: true, attempt: 1 });
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS * 2);
      expect(comp.frameProblem()).toBe('none');
    });

    it('a Windows server whose agent sends a raw frame is the desktop of an agent in a user session, not "agent too old" (VEZHA-26 E-VIEW; R4v-2 pinned the opposite)', async () => {
      await mountWindows();
      deliver(legacyJpeg());
      expect(comp.viewerPath()).toBe('legacy');
      expect(comp.rdpProblem()).toBe('none');
      expect(q('[data-testid="rdp-agent-too-old"]')).toBeNull();
      expect(comp.detectedPath()).toBe('legacy');
      expect(comp.pathSource()).toBe('detected');
    });

    it('Darwin (macOS) is the legacy stream, not Windows', async () => {
      await mount({ os: 'Darwin 24.1.0' });
      expect(comp.isWindows()).toBe(false);
      expect(comp.viewerPath()).toBe('legacy');
      expect(comp.pathSource()).toBe('os');
    });
  });

  // ───────────────────────────── G4d: uniformly black frames ─────────────────────────────

  describe('G4d: frames arrive but are uniformly black', () => {
    let pixels: ReturnType<typeof vi.fn>;
    const blackPx = () => block(0, 0, 0);
    const brightPx = () => block(200, 200, 200);

    beforeEach(async () => {
      await mount({ os: 'linux' });
      pixels = vi.spyOn(comp, 'sampleFramePixels').mockImplementation(blackPx) as unknown as ReturnType<typeof vi.fn>;
      paintLegacyFrame();
    });

    /** One interval of fresh black frames, then the sample runs. */
    const frameThenSample = () => {
      paintLegacyFrame();
      advance(BLACK_SAMPLE_INTERVAL_MS);
    };

    it('the hint appears after BLACK_SAMPLES_FOR_HINT black samples (not earlier) as a live-region message', () => {
      for (let i = 1; i < BLACK_SAMPLES_FOR_HINT; i++) {
        frameThenSample();
        expect(comp.blackScreen(), `after ${i}`).toBe(false);
      }
      frameThenSample();
      expect(comp.blackScreen()).toBe(true);
      expect(comp.liveState()).toBe('black');
      const live = q('[data-testid="vnc-live"]')!;
      expect(live.getAttribute('role')).toBe('status');
      expect(live.getAttribute('aria-live')).toBe('polite');
      expect(live.getAttribute('aria-atomic')).toBe('true');
      const hint = live.querySelector('[data-testid="vnc-black-hint"]')!;
      expect(hint).not.toBeNull();
      expect(hint.textContent).toContain('vnc.blackTitle');
      expect(hint.textContent).toContain('vnc.blackHint');
    });

    it('the sampling interval is 2 s (and the monitor ticks every second)', () => {
      expect(BLACK_SAMPLE_INTERVAL_MS).toBe(2_000);
      expect(VNC_MONITOR_TICK_MS).toBe(1_000);
      expect(BLACK_SAMPLES_FOR_HINT).toBe(3);
      pixels.mockClear();
      paintLegacyFrame();
      advance(BLACK_SAMPLE_INTERVAL_MS - 1);
      expect(pixels).toHaveBeenCalledTimes(0);
      advance(1);
      expect(pixels).toHaveBeenCalledTimes(1);
    });

    it('a stalled stream is not sampled again (no new frame, no new verdict)', () => {
      advance(BLACK_SAMPLE_INTERVAL_MS); // the one frame of the beforeEach is judged once
      expect(pixels).toHaveBeenCalledTimes(1);
      pixels.mockClear();
      advance(BLACK_SAMPLE_INTERVAL_MS * 5);
      expect(pixels).not.toHaveBeenCalled();
      expect(comp.blackScreen()).toBe(false);
    });

    it('one picture that is not black clears the hint at once and resets the count', () => {
      for (let i = 0; i < BLACK_SAMPLES_FOR_HINT; i++) frameThenSample();
      expect(comp.blackScreen()).toBe(true);
      pixels.mockImplementation(brightPx);
      frameThenSample();
      expect(comp.blackScreen()).toBe(false);
      expect(q('[data-testid="vnc-black-hint"]')).toBeNull();
      // the count starts again: two black samples are not enough
      pixels.mockImplementation(blackPx);
      frameThenSample();
      frameThenSample();
      expect(comp.blackScreen()).toBe(false);
      frameThenSample();
      expect(comp.blackScreen()).toBe(true);
    });

    it('a bright sample in between breaks the run (the samples must be consecutive)', () => {
      frameThenSample();
      frameThenSample();
      pixels.mockImplementation(brightPx);
      frameThenSample();
      pixels.mockImplementation(blackPx);
      frameThenSample();
      frameThenSample();
      expect(comp.blackScreen()).toBe(false);
    });

    it('an unreadable canvas (null sample) neither raises nor clears the hint', () => {
      for (let i = 0; i < BLACK_SAMPLES_FOR_HINT; i++) frameThenSample();
      expect(comp.blackScreen()).toBe(true);
      pixels.mockImplementation(() => null as never);
      frameThenSample();
      expect(comp.blackScreen()).toBe(true);
      comp.blackScreen.set(false);
      for (let i = 0; i < 6; i++) frameThenSample();
      expect(comp.blackScreen()).toBe(false);
    });

    it('a normal desktop never shows the hint', () => {
      pixels.mockImplementation(brightPx);
      for (let i = 0; i < 10; i++) frameThenSample();
      expect(comp.blackScreen()).toBe(false);
      expect(q('[data-testid="vnc-black-hint"]')).toBeNull();
    });

    it('the hint is dropped with the session: a reconnect, a session end and a revocation', () => {
      for (let i = 0; i < BLACK_SAMPLES_FOR_HINT; i++) frameThenSample();
      expect(comp.blackScreen()).toBe(true);
      opts.onOpen?.({ reconnect: true, attempt: 1 });
      fixture.detectChanges();
      expect(comp.blackScreen()).toBe(false);
      paintLegacyFrame();
      for (let i = 0; i < BLACK_SAMPLES_FOR_HINT; i++) frameThenSample();
      expect(comp.blackScreen()).toBe(true);
      opts.onSessionEnded?.();
      expect(comp.blackScreen()).toBe(false);
      expect(vi.getTimerCount()).toBe(0);
    });

    it('works on the Remote Desktop path as well (a locked or empty session paints black)', async () => {
      TestBed.resetTestingModule();
      await mountWindows();
      const spy = vi.spyOn(comp, 'sampleFramePixels').mockImplementation(blackPx);
      connectRdp();
      for (let i = 0; i < BLACK_SAMPLES_FOR_HINT; i++) {
        paintBridgeFrame();
        advance(BLACK_SAMPLE_INTERVAL_MS);
      }
      expect(spy).toHaveBeenCalledTimes(BLACK_SAMPLES_FOR_HINT);
      expect(comp.blackScreen()).toBe(true);
      expect(q('[data-testid="vnc-black-hint"]')).not.toBeNull();
    });

    it('the sample is a 32x32 block drawn from the canvas into a throw-away canvas; nothing is stored or sent', () => {
      pixels.mockRestore();
      const drawImage = vi.fn();
      const getImageData = vi.fn(() => ({ data: block(9, 9, 9) }));
      (HTMLCanvasElement.prototype.getContext as unknown as ReturnType<typeof vi.fn>).mockReturnValue({
        drawImage,
        getImageData,
      });
      const canvas = q('canvas.vnc-canvas') as HTMLCanvasElement;
      canvas.width = 640;
      canvas.height = 360;
      const sent = send.mock.calls.length;
      const data = comp.sampleFramePixels()!;
      expect(data.length).toBe(32 * 32 * 4);
      expect(drawImage).toHaveBeenCalledWith(canvas, 0, 0, 32, 32);
      expect(getImageData).toHaveBeenCalledWith(0, 0, 32, 32);
      expect(send.mock.calls.length).toBe(sent);
      // a canvas with no size, or a context that throws, yields no sample
      canvas.width = 0;
      expect(comp.sampleFramePixels()).toBeNull();
      canvas.width = 640;
      getImageData.mockImplementation(() => {
        throw new Error('tainted');
      });
      expect(comp.sampleFramePixels()).toBeNull();
    });
  });

  // ───────────────────────────── G4e: diagnostic line ─────────────────────────────

  describe('G4e: the diagnostic line', () => {
    it('shows the path, its source, the agent version, the os and "none yet" before the first picture', async () => {
      await mountWindows();
      const diag = q('[data-testid="vnc-diag"]')!;
      expect(diag).not.toBeNull();
      expect(diag.tagName).toBe('DL');
      expect(diag.getAttribute('aria-label')).toBe('vnc.diagTitle');
      expect(diag.getAttribute('aria-live')).toBeNull(); // it ticks every second: never a live region
      expect(q('[data-testid="vnc-diag-path"]')!.getAttribute('data-path')).toBe('rdp');
      expect(q('[data-testid="vnc-diag-path"]')!.getAttribute('data-source')).toBe('os');
      expect(text('[data-testid="vnc-diag-path"]')).toContain('vnc.pathRdp');
      expect(text('[data-testid="vnc-diag-path"]')).not.toContain('vnc.diagDetected');
      expect(text('[data-testid="vnc-diag-agent"]')).toBe('1.9.0');
      expect(text('[data-testid="vnc-diag-os"]')).toBe('Windows 11 Pro');
      expect(text('[data-testid="vnc-diag-frame"]')).toContain('vnc.diagNoFrame');
    });

    it('missing agent version and os read as unknown, never "null" or blank', async () => {
      await mount({ os: '', agentVersion: null });
      expect(text('[data-testid="vnc-diag-agent"]')).toBe('vnc.diagUnknown');
      expect(text('[data-testid="vnc-diag-os"]')).toBe('vnc.diagUnknown');
      expect(text('[data-testid="vnc-diag-path"]')).toContain('vnc.pathUnknown');
      expect(q('[data-testid="vnc-diag"]')!.textContent).not.toContain('null');
    });

    it('the age of the last picture and the picture count are refreshed every second', async () => {
      await mount({ os: 'linux', agentVersion: '2.0.1' });
      paintLegacyFrame();
      paintLegacyFrame();
      expect(comp.lastFrameAgeS()).toBe(0);
      advance(VNC_MONITOR_TICK_MS);
      expect(comp.lastFrameAgeS()).toBe(1);
      expect(comp.framesShown()).toBe(2);
      expect(text('[data-testid="vnc-diag-frame"]')).toContain('1 vnc.diagSecondsAgo');
      expect(text('[data-testid="vnc-diag-frame"]')).toContain('2 vnc.diagFrames');
      advance(VNC_MONITOR_TICK_MS * 6);
      expect(comp.lastFrameAgeS()).toBe(7);
      paintLegacyFrame();
      advance(VNC_MONITOR_TICK_MS);
      expect(comp.lastFrameAgeS()).toBe(1);
      expect(comp.framesShown()).toBe(3);
    });

    it('the monitor starts with the first picture only (no timer for an idle form) and one interval is enough', async () => {
      await mountWindows();
      expect(vi.getTimerCount()).toBe(VNC_PROBE_RETRY_MS.length); // the pending re-sends of the capability probe (VEZHA-26 E-VIEW)
      connectRdp();
      const withDeadline = vi.getTimerCount();
      paintBridgeFrame();
      paintBridgeFrame();
      paintBridgeFrame();
      // the deadline timer went, one monitor interval came (never one per frame)
      expect(vi.getTimerCount()).toBe(withDeadline);
    });
  });

  // ───────────────────────────── a11y, text, i18n ─────────────────────────────

  describe('a11y and text', () => {
    it('the status region exists before it has anything to say (so the first message is announced)', async () => {
      await mountWindows();
      const live = q('[data-testid="vnc-live"]')!;
      expect(live).not.toBeNull();
      expect(live.getAttribute('role')).toBe('status');
      expect(live.textContent!.trim()).toBe('');
    });

    it('the canvas, the login fields and the notices carry accessible names', async () => {
      await mountWindows();
      expect(q('canvas.vnc-canvas')!.getAttribute('aria-label')).toBe('vnc.canvasLabel');
      expect(q('input[name="username"]')!.getAttribute('aria-label')).toBe('vnc.username');
      expect(q('input[name="password"]')!.getAttribute('aria-label')).toBe('vnc.password');
    });

    it('the no-picture notice is the only alert it adds, and has the Reconnect button as a real button', async () => {
      await mountWindows();
      connectRdp();
      advance(RDP_FIRST_FRAME_TIMEOUT_MS);
      const alerts = el().querySelectorAll('[role="alert"]');
      expect(alerts.length).toBe(1);
      const btn = q('[data-testid="vnc-retry"]') as HTMLButtonElement;
      expect(btn.tagName).toBe('BUTTON');
      expect(btn.type).toBe('button');
    });

    it('every new vnc key exists in en AND uk, non-empty, with the same placeholders', () => {
      const flat = (o: Record<string, unknown>, prefix = ''): Record<string, string> =>
        Object.entries(o).reduce<Record<string, string>>((acc, [k, v]) => {
          if (typeof v === 'string') acc[prefix + k] = v;
          else Object.assign(acc, flat(v as Record<string, unknown>, `${prefix}${k}.`));
          return acc;
        }, {});
      const a = flat(en.vnc as unknown as Record<string, unknown>);
      const b = flat(uk.vnc as unknown as Record<string, unknown>);
      const keys = [
        'canvasLabel',
        'waitingForFrame',
        'noFrameTitle',
        'noFrameRdp',
        'noFrameLegacy',
        'noFrameUnknown',
        'reconnect',
        'blackTitle',
        'blackHint',
        'diagTitle',
        'diagPath',
        'diagDetected',
        'diagAgent',
        'diagOs',
        'diagFrame',
        'diagUnknown',
        'diagNoFrame',
        'diagSecondsAgo',
        'diagFrames',
        'diagDecodeErrors',
        'pathRdp',
        'pathLegacy',
        'pathUnknown',
      ];
      const ph = (s: string) => (s.match(/\{\{[^}]+\}\}/g) ?? []).join('|');
      for (const k of keys) {
        expect(a[k], `en.vnc.${k}`).toBeTruthy();
        expect(b[k], `uk.vnc.${k}`).toBeTruthy();
        expect(ph(a[k])).toBe(ph(b[k]));
      }
    });

    it('the notices name the causes and the next step (locked console, no frames, still starting, reconnect)', () => {
      expect(en.vnc.noFrameRdp).toMatch(/locked/i);
      expect(en.vnc.noFrameRdp).toMatch(/starting/i);
      expect(en.vnc.noFrameRdp).toMatch(/not sending frames/i);
      expect(en.vnc.noFrameRdp).toMatch(/reconnect/i);
      expect(en.vnc.noFrameLegacy).toMatch(/graphical session/i);
      expect(en.vnc.noFrameLegacy).toMatch(/vezha-agent install/);
      expect(en.vnc.noFrameUnknown).toMatch(/Windows/);
      expect(en.vnc.blackTitle).toMatch(/locked or cannot be captured/i);
      expect(en.vnc.blackHint).toMatch(/service/i);
    });
  });
});
