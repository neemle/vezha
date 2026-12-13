import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { TranslateModule } from '@ngx-translate/core';
import { of } from 'rxjs';
import {
  VncComponent,
  VNC_PROBE_RETRY_MS,
  LEGACY_FIRST_FRAME_TIMEOUT_MS,
  RDP_LOGIN_ACK_TIMEOUT_MS,
  BRIDGE_MIN_AGENT_VERSION,
  BLACK_SAMPLE_INTERVAL_MS,
  BLACK_SAMPLES_FOR_HINT,
  VNC_MONITOR_TICK_MS,
  agentVersionBefore,
} from './vnc.component';
import { ServerService } from '../../core/api/server.service';
import { WebSocketService, ReconnectingOptions } from '../../core/services/websocket.service';
import en from '../../../../public/assets/i18n/en.json';
import uk from '../../../../public/assets/i18n/uk.json';

/**
 * VEZHA-26 E-VIEW: the agent says what its session can show (`vnc_hello`), the viewer no longer
 * guesses from the first frame. Before, the agent of a USER session on Windows (capture loop on,
 * bridge present) was told "too old" because its first message was a raw frame (VEZHA-208 E2E,
 * finding 1). The cases: the probe, the three hellos (user session, service, no bridge), what
 * happens without a hello (agents deployed before this change), and the compatibility rules.
 *
 * Fake timers are installed per spec; `Image` and the object-URL functions are replaced as
 * globals (never a shared module) and restored.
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

describe('agentVersionBefore (VEZHA-26 E-VIEW)', () => {
  it('compares the three numbers, not the strings', () => {
    expect(agentVersionBefore('0.8.35', '0.8.36')).toBe(true);
    expect(agentVersionBefore('0.8.36', '0.8.36')).toBe(false);
    expect(agentVersionBefore('0.8.37', '0.8.36')).toBe(false);
    expect(agentVersionBefore('0.9.0', '0.8.36')).toBe(false);
    expect(agentVersionBefore('1.0.0', '0.8.36')).toBe(false);
    expect(agentVersionBefore('0.7.99', '0.8.36')).toBe(true);
    expect(agentVersionBefore('0.8.9', '0.8.36')).toBe(true); // 9 < 36 as numbers (a string compare says 9 > 3)
    expect(agentVersionBefore('0.8.100', '0.8.36')).toBe(false); // 100 > 36 (a string compare says 1 < 3)
  });

  it('reads a v prefix and a suffix, and claims nothing about a version it cannot read', () => {
    expect(agentVersionBefore('v0.8.35', '0.8.36')).toBe(true);
    expect(agentVersionBefore('0.8.35-rc1', '0.8.36')).toBe(true);
    expect(agentVersionBefore(' 0.8.35 ', '0.8.36')).toBe(true);
    for (const v of ['', 'mock-1.0', 'unknown', '1.2', 'abc', '..', null, undefined]) {
      expect(agentVersionBefore(v, '0.8.36'), String(v)).toBe(false);
    }
    expect(agentVersionBefore('0.8.35', 'not a version')).toBe(false);
  });

  it('the first bridge release is the documented constant', () => {
    expect(BRIDGE_MIN_AGENT_VERSION).toBe('0.8.36');
  });
});

describe('VncComponent: the agent hello decides what to show (VEZHA-26 E-VIEW)', () => {
  let fixture: ComponentFixture<VncComponent>;
  let comp: VncComponent;
  let opts: ReconnectingOptions;
  let connect: ReturnType<typeof vi.fn>;
  let send: ReturnType<typeof vi.fn>;
  let urlApi: Record<string, unknown>;
  let drawImage: ReturnType<typeof vi.fn>;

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
  const hello = (capture: unknown, bridge: unknown, extra: Record<string, unknown> = {}) =>
    status({ type: 'vnc_hello', v: 1, capture, rdp_bridge: bridge, agent_version: '0.8.99', os: 'windows', ...extra });
  const bridgeFrame = () => tagged(0x01, new Uint8Array([0xff, 0xd8, 0xff, 0xd9]));
  const legacyJpeg = () => new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0xff, 0xd9]).buffer;
  const deliver = (data: ArrayBuffer) => {
    opts.onMessage?.({ data } as MessageEvent);
    fixture.detectChanges();
  };
  const decodeAll = () => {
    for (const img of FakeImage.pending.splice(0)) img.onload?.();
    fixture.detectChanges();
  };
  const paintLegacy = () => {
    deliver(legacyJpeg());
    decodeAll();
  };
  const paintBridge = () => {
    deliver(bridgeFrame());
    decodeAll();
  };
  const advance = (ms: number) => {
    vi.advanceTimersByTime(ms);
    fixture.detectChanges();
  };
  const login = (user = 'alice', pass = 'pw-eview') => {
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
  /** The JSON messages the viewer sent, in order. */
  const sentJson = (): Array<{ type: string }> =>
    send.mock.calls
      .map((c) => c[0] as Uint8Array)
      .filter((b) => b.length > 0 && b[0] === 0x7b)
      .map((b) => JSON.parse(new TextDecoder().decode(b)) as { type: string });
  const probes = () => sentJson().filter((m) => m.type === 'vnc_probe');

  async function mount(server: Record<string, unknown>): Promise<void> {
    vi.useRealTimers();
    send = vi.fn().mockReturnValue(true);
    connect = vi.fn((_path: string, o: ReconnectingOptions) => {
      opts = o;
      return { socket: () => null, send, isConnected: () => true, reconnectNow: vi.fn(), close: vi.fn() };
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
  const mountWindows = (version: string | null = '0.8.36') => mount({ os: 'Windows 11 Pro', agentVersion: version });

  beforeEach(() => {
    FakeImage.pending = [];
    vi.stubGlobal('Image', FakeImage);
    urlApi = URL as unknown as Record<string, unknown>;
    urlApi['createObjectURL'] = vi.fn(() => 'blob:x');
    urlApi['revokeObjectURL'] = vi.fn();
    drawImage = vi.fn();
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue({ drawImage } as unknown as CanvasRenderingContext2D);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    delete urlApi['createObjectURL'];
    delete urlApi['revokeObjectURL'];
  });

  // ───────────────────────────── the probe ─────────────────────────────

  describe('the capability probe', () => {
    it('is sent when the socket opens, and re-sent on the documented schedule until answered', async () => {
      await mountWindows();
      expect(probes()).toEqual([{ type: 'vnc_probe', v: 1 }]);
      expect(VNC_PROBE_RETRY_MS).toEqual([1_500, 4_000]);
      advance(1_499);
      expect(probes().length).toBe(1);
      advance(1);
      expect(probes().length).toBe(2);
      advance(4_000 - 1_500 - 1);
      expect(probes().length).toBe(2);
      advance(1);
      expect(probes().length).toBe(3);
      advance(60_000);
      expect(probes().length).toBe(3); // three messages in all: an agent from before the hello is not nagged
    });

    it('is sent as the exact bytes of the agent fixture', async () => {
      await mountWindows();
      const sent = send.mock.calls[0][0] as Uint8Array;
      expect(new TextDecoder().decode(sent)).toBe('{"type":"vnc_probe","v":1}');
    });

    it('stops at the first hello: no re-send after it', async () => {
      await mountWindows();
      deliver(hello('legacy', 'available'));
      advance(60_000);
      expect(probes().length).toBe(1);
    });

    it('a hello with values the viewer does not know does NOT stop the re-sends (it decided nothing)', async () => {
      await mountWindows();
      deliver(hello('holographic', 'available'));
      advance(1_500);
      expect(probes().length).toBe(2);
    });

    it('is asked of a Windows server and of a server without an os, never of another system', async () => {
      await mount({ os: 'Ubuntu 24.04', agentVersion: '0.8.36' });
      expect(probes().length).toBe(0);
      advance(60_000);
      expect(probes().length).toBe(0);
      TestBed.resetTestingModule();
      await mount({ os: '', agentVersion: '0.8.36' });
      expect(probes().length).toBe(1);
      TestBed.resetTestingModule();
      await mount({ os: 'Darwin 24.1.0', agentVersion: '0.8.36' });
      expect(probes().length).toBe(0);
    });

    it('is asked again on every new socket connection, without stacking the timers of the last one', async () => {
      await mountWindows();
      advance(1_000);
      opts.onOpen?.({ reconnect: true, attempt: 1 });
      fixture.detectChanges();
      expect(probes().length).toBe(2);
      advance(1_499); // the old connection's 1.5 s timer would fire at +500 ms
      expect(probes().length).toBe(2);
      advance(1);
      expect(probes().length).toBe(3);
      advance(60_000);
      expect(probes().length).toBe(4); // 1 + 3 of the second connection minus the first connection's two cancelled
    });

    it('is not sent after the view is destroyed', async () => {
      await mountWindows();
      fixture.destroy();
      advance(60_000);
      expect(probes().length).toBe(1);
    });
  });

  // ───────────────────────────── hello: the agent of a user session ─────────────────────────────

  describe('hello: capture legacy, bridge available (the agent of a user session on Windows)', () => {
    beforeEach(async () => {
      await mountWindows();
    });

    it('shows the desktop: the raw frames are drawn, nothing says "too old", the sign-in is one click away', () => {
      deliver(hello('legacy', 'available'));
      expect(comp.viewerPath()).toBe('legacy');
      expect(comp.pathSource()).toBe('agent');
      paintLegacy();
      expect(drawImage).toHaveBeenCalledTimes(1);
      expect(comp.hasFrame()).toBe(true);
      expect(comp.rdpProblem()).toBe('none');
      expect(q('[data-testid="agent-predates-bridge"]')).toBeNull();
      expect(q('[data-testid="rdp-agent-too-old"]')).toBeNull();
      expect(q('form.rdp-login')).toBeNull();
      expect(q('canvas.vnc-hidden')).toBeNull();
      expect(q('[data-testid="vnc-open-login"]')).not.toBeNull();
    });

    it('is not a login acknowledgement (it never clears the login deadline)', () => {
      deliver(hello('legacy', 'available'));
      (q('[data-testid="vnc-open-login"]') as HTMLButtonElement).click();
      fixture.detectChanges();
      login();
      expect(comp.rdpState()).toBe('connecting');
      deliver(hello('legacy', 'available')); // the answer to a re-sent probe, in the middle of the login
      advance(RDP_LOGIN_ACK_TIMEOUT_MS);
      // proven bridge-era, but silent about THIS login: the agent is busy, not old
      expect(comp.rdpProblem()).toBe('no_ack_retry');
    });

    it('a late answer to a re-sent probe, in the middle of a login, leaves the login to its own deadlines (no picture notice)', () => {
      deliver(hello('legacy', 'available'));
      comp.openLogin();
      fixture.detectChanges();
      login();
      deliver(status({ type: 'rdp_connecting' }));
      deliver(hello('legacy', 'available'));
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS + 1_000);
      expect(comp.rdpState()).toBe('connecting');
      expect(comp.frameProblem()).toBe('none');
      expect(q('[data-testid="vnc-no-frame"]')).toBeNull();
    });

    it('the sign-in button opens the form over the picture and the back button returns to it', () => {
      deliver(hello('legacy', 'available'));
      paintLegacy();
      (q('[data-testid="vnc-open-login"]') as HTMLButtonElement).click();
      fixture.detectChanges();
      expect(q('form.rdp-login')).not.toBeNull();
      expect(q('canvas.vnc-hidden')).not.toBeNull();
      expect(q('[data-testid="vnc-open-login"]')).toBeNull(); // no second way to open what is open
      (q('[data-testid="vnc-close-login"]') as HTMLButtonElement).click();
      fixture.detectChanges();
      expect(q('form.rdp-login')).toBeNull();
      expect(q('canvas.vnc-hidden')).toBeNull();
      expect(q('[data-testid="vnc-open-login"]')).not.toBeNull();
    });

    it('the back button is disabled while a login is under way, and closeLogin ignores it then', () => {
      deliver(hello('legacy', 'available'));
      comp.openLogin();
      fixture.detectChanges();
      login();
      expect((q('[data-testid="vnc-close-login"]') as HTMLButtonElement).disabled).toBe(true);
      comp.closeLogin();
      fixture.detectChanges();
      expect(q('form.rdp-login')).not.toBeNull();
      expect(comp.rdpState()).toBe('connecting');
    });

    it('a sign-in takes over from the desktop stream: the stale desktop is hidden until the first bridge frame, raw frames in flight are not drawn', () => {
      deliver(hello('legacy', 'available'));
      paintLegacy();
      comp.openLogin();
      fixture.detectChanges();
      login();
      deliver(status({ type: 'rdp_connecting' }));
      deliver(status({ type: 'rdp_connected', width: 1280, height: 720 }));
      expect(comp.rdpState()).toBe('connected');
      expect(comp.hasFrame()).toBe(false); // the desktop stream's picture is not the session's
      expect(q('canvas.vnc-hidden')).not.toBeNull();
      expect(q('.rdp-toolbar')).not.toBeNull(); // Ctrl+Alt+Del, microphone
      const before = drawImage.mock.calls.length;
      paintLegacy(); // a capture frame that was in flight
      expect(drawImage.mock.calls.length).toBe(before);
      paintBridge();
      expect(drawImage.mock.calls.length).toBe(before + 1);
      expect(q('canvas.vnc-hidden')).toBeNull();
      expect(comp.hasFrame()).toBe(true);
    });

    it('a bridge session that never paints gets the no-picture alert, as on the bridge path', () => {
      deliver(hello('legacy', 'available'));
      paintLegacy();
      comp.openLogin();
      fixture.detectChanges();
      login();
      deliver(status({ type: 'rdp_connected' }));
      advance(12_000);
      expect(comp.frameProblem()).toBe('no_frame_rdp');
    });

    it('a failed sign-in shows the agent error beside the form and the desktop stays reachable', () => {
      deliver(hello('legacy', 'available'));
      paintLegacy();
      comp.openLogin();
      fixture.detectChanges();
      login();
      deliver(status({ type: 'rdp_error', message: 'bad password', code: 'E1' }));
      expect(text('[data-testid="rdp-error"]')).toContain('bad password');
      expect(q('[data-testid="rdp-agent-too-old"]')).toBeNull();
      expect(q('[data-testid="vnc-close-login"]')).not.toBeNull();
      comp.closeLogin();
      fixture.detectChanges();
      expect(comp.rdpState()).toBe('idle');
      expect(comp.rdpError()).toBe('');
      expect(q('form.rdp-login')).toBeNull();
    });

    it('the diagnostic line names the mode, the source and what the agent reported', () => {
      deliver(hello('legacy', 'available', { agent_version: '0.8.37' }));
      expect(q('[data-testid="vnc-diag-path"]')!.getAttribute('data-path')).toBe('legacy');
      expect(q('[data-testid="vnc-diag-path"]')!.getAttribute('data-source')).toBe('agent');
      expect(text('[data-testid="vnc-diag-path"]')).toContain('vnc.pathLegacyBridge');
      const caps = text('[data-testid="vnc-diag-caps"]');
      expect(caps).toContain('vnc.capsCaptureLegacy');
      expect(caps).toContain('vnc.capsBridgeAvailable');
      expect(comp.agentCaps()).toEqual({ capture: 'legacy', rdpBridge: true, version: '0.8.37', os: 'windows' });
    });

    it('black frames offer the sign-in right there', () => {
      const probe = comp as unknown as { sampleFramePixels: () => Uint8ClampedArray | null };
      const black = new Uint8ClampedArray(32 * 32 * 4);
      for (let i = 3; i < black.length; i += 4) black[i] = 255;
      vi.spyOn(probe, 'sampleFramePixels').mockReturnValue(black);
      deliver(hello('legacy', 'available'));
      paintLegacy();
      for (let i = 0; i < BLACK_SAMPLES_FOR_HINT + 1; i++) {
        deliver(legacyJpeg());
        decodeAll();
        advance(Math.max(BLACK_SAMPLE_INTERVAL_MS, VNC_MONITOR_TICK_MS));
      }
      expect(comp.blackScreen()).toBe(true);
      expect(q('[data-testid="vnc-black-hint"]')).not.toBeNull();
      expect(q('[data-testid="vnc-open-login"]')).not.toBeNull();
    });
  });

  // ───────────────────────────── hello: a service ─────────────────────────────

  describe('hello: capture none, bridge available (the agent as a Windows service)', () => {
    beforeEach(async () => {
      await mountWindows();
    });

    it('offers the sign-in at once and has no desktop to wait for', () => {
      deliver(hello('none', 'available'));
      expect(comp.viewerPath()).toBe('rdp');
      expect(comp.pathSource()).toBe('agent');
      expect(q('form.rdp-login')).not.toBeNull();
      expect(q('[data-testid="vnc-open-login"]')).toBeNull();
      expect(comp.frameProblem()).toBe('none');
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS * 3);
      expect(comp.frameProblem()).toBe('none'); // silent until the login, by design
      expect(q('[data-testid="vnc-waiting"]')).toBeNull();
    });

    it('a raw frame from it is not drawn and is not "too old" either (the agent said it streams none)', () => {
      deliver(hello('none', 'available'));
      deliver(legacyJpeg());
      decodeAll();
      expect(drawImage).not.toHaveBeenCalled();
      expect(comp.viewerPath()).toBe('rdp');
      expect(comp.rdpProblem()).toBe('none');
      expect(q('form.rdp-login')).not.toBeNull();
    });

    it('a stray raw frame while a login is under way does not fail the login (the hello said this agent streams none)', () => {
      deliver(hello('none', 'available'));
      login();
      expect(comp.rdpState()).toBe('connecting');
      deliver(legacyJpeg());
      decodeAll();
      expect(comp.rdpState()).toBe('connecting');
      expect(comp.rdpProblem()).toBe('none');
      expect(comp.detectedPath()).toBeNull();
      expect(drawImage).not.toHaveBeenCalled();
    });

    it('a login works as on every bridge path', () => {
      deliver(hello('none', 'available'));
      login();
      deliver(status({ type: 'rdp_connecting' }));
      deliver(status({ type: 'rdp_connected' }));
      paintBridge();
      expect(comp.rdpState()).toBe('connected');
      expect(comp.hasFrame()).toBe(true);
      expect(sentJson().some((m) => m.type === 'rdp_login')).toBe(true);
    });

    it('an unknown os is decided by the hello, not by a first message: no waiting for a detection', async () => {
      TestBed.resetTestingModule();
      await mount({ os: '', agentVersion: '0.8.36' });
      expect(comp.viewerPath()).toBe('unknown');
      deliver(hello('none', 'available'));
      expect(comp.viewerPath()).toBe('rdp');
      expect(comp.detectedPath()).toBeNull();
      expect(comp.pathSource()).toBe('agent');
      expect(q('form.rdp-login')).not.toBeNull();
      expect(comp.frameProblem()).toBe('none');
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS * 3);
      expect(comp.frameProblem()).toBe('none');
    });
  });

  // ───────────────────────────── hello: no bridge, nothing at all ─────────────────────────────

  describe('hello: no bridge', () => {
    it('capture legacy, bridge unavailable (a build without it) on a server without os: the plain stream, no login anywhere', async () => {
      await mount({ os: '', agentVersion: '0.8.36' });
      deliver(hello('legacy', 'unavailable', { os: 'linux' }));
      expect(comp.viewerPath()).toBe('legacy');
      expect(comp.bridgeOffered()).toBe(false);
      expect(q('[data-testid="vnc-open-login"]')).toBeNull();
      expect(q('form.rdp-login')).toBeNull();
      paintLegacy();
      expect(drawImage).toHaveBeenCalledTimes(1);
      expect(text('[data-testid="vnc-diag-path"]')).toContain('vnc.pathLegacy');
      expect(text('[data-testid="vnc-diag-path"]')).not.toContain('Bridge');
    });

    it('a Linux agent hello is not mistaken for the first message of a bridge on an unknown path', async () => {
      await mount({ os: '', agentVersion: '0.8.36' });
      deliver(hello('legacy', 'unavailable', { os: 'linux' }));
      expect(comp.detectedPath()).toBeNull();
      expect(comp.viewerPath()).toBe('legacy');
      expect(comp.rdpState()).toBe('idle');
    });

    it('capture none, bridge unavailable: says there is nothing to show, offers no login', async () => {
      await mountWindows();
      deliver(hello('none', 'unavailable'));
      expect(comp.nothingToShow()).toBe(true);
      expect(q('[data-testid="vnc-nothing-to-show"]')).not.toBeNull();
      expect(q('form.rdp-login')).toBeNull();
      expect(q('[data-testid="vnc-open-login"]')).toBeNull();
    });
  });

  // ───────────────────────────── a hello that is not one ─────────────────────────────

  describe('what is not a hello decides nothing', () => {
    it.each([
      ['an unknown capture', { capture: 'holographic', rdp_bridge: 'available' }],
      ['an unknown bridge state', { capture: 'legacy', rdp_bridge: 'maybe' }],
      ['a missing capture', { rdp_bridge: 'available' }],
      ['a missing bridge field', { capture: 'legacy' }],
      ['numbers for strings', { capture: 1, rdp_bridge: 2 }],
      ['null fields', { capture: null, rdp_bridge: null }],
      ['upper case', { capture: 'LEGACY', rdp_bridge: 'AVAILABLE' }],
    ])('%s: the viewer goes on as before', async (_name, fields) => {
      await mountWindows();
      deliver(status({ type: 'vnc_hello', v: 1, ...fields }));
      expect(comp.agentCaps()).toBeNull();
      expect(comp.viewerPath()).toBe('rdp');
      expect(q('form.rdp-login')).not.toBeNull();
    });

    it('a hello that is not JSON, or JSON that is not an object, is ignored without throwing', async () => {
      await mountWindows();
      expect(() => deliver(tagged(0x03, 'not json'))).not.toThrow();
      expect(() => deliver(tagged(0x03, 'null'))).not.toThrow();
      expect(() => deliver(tagged(0x03, '[1,2]'))).not.toThrow();
      expect(() => deliver(tagged(0x03, '7'))).not.toThrow();
      expect(comp.agentCaps()).toBeNull();
    });

    it('only a 0x03 status can be a hello: the same JSON behind another tag is not', async () => {
      await mountWindows();
      deliver(tagged(0x01, JSON.stringify({ type: 'vnc_hello', capture: 'none', rdp_bridge: 'available' })));
      deliver(tagged(0x02, JSON.stringify({ type: 'vnc_hello', capture: 'none', rdp_bridge: 'available' })));
      expect(comp.agentCaps()).toBeNull();
    });

    it('the text fields are bounded plain text (control characters and bidi marks dropped, length capped)', async () => {
      await mountWindows();
      deliver(hello('legacy', 'available', { agent_version: `1.0\u0007‮.0${'x'.repeat(500)}`, os: 42 }));
      const caps = comp.agentCaps()!;
      expect(caps.version.startsWith('1.0 .0xxx')).toBe(true); // a control character becomes a space, a bidi mark vanishes
      expect(caps.version.length).toBeLessThanOrEqual(303);
      expect(caps.os).toBe('');
    });

    it('a later hello replaces an earlier one (the agent was reinstalled as another kind)', async () => {
      await mountWindows();
      deliver(hello('legacy', 'available'));
      expect(comp.viewerPath()).toBe('legacy');
      deliver(hello('none', 'available'));
      expect(comp.viewerPath()).toBe('rdp');
    });

    it('a reconnect keeps what the agent said until it answers again', async () => {
      await mountWindows();
      deliver(hello('legacy', 'available'));
      opts.onOpen?.({ reconnect: true, attempt: 1 });
      fixture.detectChanges();
      expect(comp.viewerPath()).toBe('legacy');
      expect(probes().length).toBe(2);
    });
  });

  // ───────────────────────────── no hello: agents deployed before this change ─────────────────────────────

  describe('no hello (an agent from before it)', () => {
    it('the user-session agent of a current build: raw frames are DRAWN, the sign-in is offered, nothing says "too old" (the E2E finding)', async () => {
      await mountWindows('0.8.36');
      paintLegacy();
      expect(comp.viewerPath()).toBe('legacy');
      expect(comp.pathSource()).toBe('detected');
      expect(drawImage).toHaveBeenCalledTimes(1);
      expect(comp.rdpProblem()).toBe('none');
      expect(q('[data-testid="agent-predates-bridge"]')).toBeNull();
      expect(q('[data-testid="rdp-agent-too-old"]')).toBeNull();
      expect(q('[data-testid="vnc-open-login"]')).not.toBeNull();
      expect(text('[data-testid="vnc-diag-caps"]')).toContain('vnc.capsNotReported');
    });

    it('an agent whose version is unknown is not judged by it: drawn and offered', async () => {
      await mountWindows(null);
      paintLegacy();
      expect(comp.preBridgeAgent()).toBe(false);
      expect(q('[data-testid="vnc-open-login"]')).not.toBeNull();
      expect(q('[data-testid="agent-predates-bridge"]')).toBeNull();
    });

    it('an agent that is genuinely before the bridge, by version: the desktop is drawn, a note says to update, no sign-in is offered', async () => {
      await mountWindows('0.8.35');
      paintLegacy();
      expect(comp.viewerPath()).toBe('legacy');
      expect(drawImage).toHaveBeenCalledTimes(1); // the picture works: it is shown
      expect(comp.preBridgeAgent()).toBe(true);
      const note = q('[data-testid="agent-predates-bridge"]');
      expect(note).not.toBeNull();
      expect(note!.getAttribute('role')).toBe('status');
      expect(note!.textContent).toContain('vnc.agentTooOldTitle');
      expect(note!.textContent).toContain('vnc.agentPredatesBridge');
      expect(q('[data-testid="vnc-open-login"]')).toBeNull();
      expect(q('form.rdp-login')).toBeNull();
      expect(comp.bridgeOffered()).toBe(false);
    });

    it('the version never judges an agent that sends no frames: a silent 0.8.35 (the first bridge build as a service) gets the login form', async () => {
      await mountWindows('0.8.35');
      expect(comp.viewerPath()).toBe('rdp');
      expect(comp.preBridgeAgent()).toBe(false);
      expect(q('form.rdp-login')).not.toBeNull();
      expect(q('[data-testid="agent-predates-bridge"]')).toBeNull();
    });

    it('a login that gets raw frames back instead of an answer: the no-answer text beside the picture, the picture reachable', async () => {
      await mountWindows('0.8.36');
      expect(q('form.rdp-login')).not.toBeNull(); // before any frame the form is offered (as before)
      login();
      expect(comp.rdpState()).toBe('connecting');
      paintLegacy(); // the agent ignored the login and streams its console
      expect(comp.viewerPath()).toBe('legacy');
      expect(comp.rdpState()).toBe('error');
      expect(comp.rdpProblem()).toBe('no_ack');
      expect(q('[data-testid="rdp-no-ack"]')).not.toBeNull();
      comp.closeLogin();
      fixture.detectChanges();
      expect(q('form.rdp-login')).toBeNull();
      expect(q('canvas.vnc-hidden')).toBeNull();
      expect(q('[data-testid="vnc-open-login"]')).not.toBeNull();
    });

    it('a Windows agent that speaks the bridge protocol without a hello is unchanged', async () => {
      await mountWindows('0.8.36');
      deliver(status({ type: 'mic_close' }));
      expect(comp.viewerPath()).toBe('rdp');
      login();
      deliver(status({ type: 'rdp_connecting' }));
      deliver(status({ type: 'rdp_connected' }));
      paintBridge();
      expect(comp.rdpState()).toBe('connected');
      expect(comp.hasFrame()).toBe(true);
    });

    it('raw frames after a bridge session is up are not a reason to leave it', async () => {
      await mountWindows('0.8.36');
      login();
      deliver(status({ type: 'rdp_connecting' }));
      deliver(status({ type: 'rdp_connected' }));
      paintBridge();
      deliver(legacyJpeg());
      expect(comp.viewerPath()).toBe('rdp');
      expect(comp.rdpState()).toBe('connected');
    });

    it('a Linux server (os known, no hello, no probe) is the plain stream exactly as before', async () => {
      await mount({ os: 'Ubuntu 24.04', agentVersion: '0.8.36' });
      expect(comp.viewerPath()).toBe('legacy');
      expect(comp.bridgeOffered()).toBe(false);
      paintLegacy();
      expect(drawImage).toHaveBeenCalledTimes(1);
      expect(q('[data-testid="vnc-open-login"]')).toBeNull();
      expect(comp.pathSource()).toBe('os');
    });

    it('on the plain stream every message is drawn as a picture, whatever its first byte (compatible with every deployed agent)', async () => {
      await mount({ os: 'Ubuntu 24.04', agentVersion: '0.8.36' });
      deliver(new Uint8Array([0x01, 2, 3]).buffer);
      expect(FakeImage.pending.length).toBe(1);
    });

    it('the first-frame watchdog of the desktop stream speaks when an agent that says it streams the screen sends no picture', async () => {
      await mountWindows('0.8.36');
      deliver(hello('legacy', 'available'));
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS);
      expect(comp.frameProblem()).toBe('no_frame_legacy');
    });
  });

  // ───────────────────────────── the strings ─────────────────────────────

  describe('the new strings', () => {
    it('exist in en AND uk, non-empty, with the same placeholders', () => {
      const keys = [
        'agentTooOldTitle',
        'agentPredatesBridge',
        'signInInstead',
        'backToPicture',
        'nothingToShowTitle',
        'nothingToShow',
        'pathLegacyBridge',
        'diagCaps',
        'capsCaptureLegacy',
        'capsCaptureNone',
        'capsBridgeAvailable',
        'capsBridgeUnavailable',
        'capsNotReported',
      ];
      const ph = (s: string) => (s.match(/\{\{[^}]+\}\}/g) ?? []).join('|');
      for (const k of keys) {
        const a = (en.vnc as Record<string, string>)[k];
        const b = (uk.vnc as Record<string, string>)[k];
        expect(a, `en.vnc.${k}`).toBeTruthy();
        expect(b, `uk.vnc.${k}`).toBeTruthy();
        expect(ph(a), k).toBe(ph(b));
      }
      expect((en.vnc as Record<string, string>)['agentPredatesBridge']).toContain('{{version}}');
    });

    it('the retired "agentTooOld" text is gone from both languages (a string no template uses)', () => {
      expect((en.vnc as Record<string, string>)['agentTooOld']).toBeUndefined();
      expect((uk.vnc as Record<string, string>)['agentTooOld']).toBeUndefined();
    });
  });
});
