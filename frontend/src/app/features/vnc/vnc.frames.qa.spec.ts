import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { TranslateModule } from '@ngx-translate/core';
import { of } from 'rxjs';
import {
  VncComponent,
  RDP_FIRST_FRAME_TIMEOUT_MS,
  LEGACY_FIRST_FRAME_TIMEOUT_MS,
  isWindowsOs,
} from './vnc.component';
import { ServerService } from '../../core/api/server.service';
import { AuthService } from '../../core/auth/auth.service';
import { WebSocketService, ReconnectingOptions } from '../../core/services/websocket.service';

/**
 * VEZHA-26 R4v-2 QA: what the author's spec does not pin. (1) the os matcher against a table of
 * strings, (2) timers of every path are all gone after destroy (and a destroy before the
 * deferred socket open opens nothing), (3) a seeded random walk over every event the viewer can
 * see, with the invariants that must hold after each one (no stale alert after a frame, no
 * "waiting" that sticks, one alert at most, no timer left), (4) the transitions the table of the
 * review names (a second login after a drawn frame, black hint after a finished session, a
 * legacy path detected after a login), (5) the real WebSocketService with the viewer's options on
 * a silent pipeline (the stale / first-byte numbers, with and without the agent's empty
 * `Started` frame).
 *
 * Fake timers per spec and restored; the globals `Image` / `URL.createObjectURL` / `WebSocket` /
 * `fetch` are replaced and put back; no `vi.mock` of a module.
 */

class FakeImage {
  static pending: FakeImage[] = [];
  onload: (() => void) | null = null;
  onerror: (() => void) | null = null;
  width = 640;
  height = 360;
  set src(_v: string) {
    FakeImage.pending.push(this);
  }
}

const block = (v: number, n = 1024): Uint8ClampedArray => {
  const out = new Uint8ClampedArray(n * 4);
  for (let i = 0; i < n; i++) out.set([v, v, v, 255], i * 4);
  return out;
};

// ───────────────────────────── (1) the os matcher ─────────────────────────────

describe('isWindowsOs: the table of the QA (VEZHA-26 R4v-2)', () => {
  const table: Array<[string | null | undefined, boolean]> = [
    ['windows', true], // what the agent reports (std::env::consts::OS)
    ['Windows', true],
    ['WINDOWS', true],
    ['win32', true],
    ['WIN32', true],
    ['win64', true],
    ['win', true],
    ['Windows_NT', true],
    ['Windows 10 Pro', true],
    ['Windows 11 Professional', true],
    ['Microsoft Windows 11 Pro', true],
    ['Microsoft Windows Server 2019 Standard', true],
    ['Windows Server 2022 Datacenter', true],
    ['Windows-11', true],
    ['windows11', true],
    ['Microsoft® Windows®', true],
    ['  windows  ', true],
    ['Darwin', false],
    ['darwin', false],
    ['Darwin 24.1.0', false],
    ['macOS', false],
    ['macos', false],
    ['Mac OS X', false],
    ['Linux', false],
    ['linux', false],
    ['Ubuntu 24.04 LTS', false],
    ['Debian GNU/Linux 12', false],
    ['FreeBSD', false],
    ['freebsd', false],
    ['Cygwin', false],
    ['MSYS_NT-10.0', false],
    ['Winnipeg', false],
    ['Twin Peaks', false],
    ['Wine', false],
    ['', false],
    ['   ', false],
    [null, false],
    [undefined, false],
  ];
  for (const [os, expected] of table) {
    it(`${JSON.stringify(os)} -> ${expected}`, () => {
      expect(isWindowsOs(os)).toBe(expected);
    });
  }
});

// ───────────────────────────── harness ─────────────────────────────

interface Harness {
  fixture: ComponentFixture<VncComponent>;
  comp: VncComponent;
  opts: () => ReconnectingOptions;
  send: ReturnType<typeof vi.fn>;
  reconnectNow: ReturnType<typeof vi.fn>;
  connect: ReturnType<typeof vi.fn>;
  close: ReturnType<typeof vi.fn>;
}

describe('VncComponent QA: transitions, timers, invariants (VEZHA-26 R4v-2)', () => {
  let h: Harness;
  let urlApi: Record<string, unknown>;
  let blackNext = false;

  const el = () => h.fixture.nativeElement as HTMLElement;
  const q = (sel: string) => el().querySelector(sel);
  const qa = (sel: string) => el().querySelectorAll(sel);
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
    h.opts().onMessage?.({ data } as MessageEvent);
    h.fixture.detectChanges();
  };
  const decodeAll = (fail = false) => {
    for (const img of FakeImage.pending.splice(0)) (fail ? img.onerror : img.onload)?.();
    h.fixture.detectChanges();
  };
  const advance = (ms: number) => {
    vi.advanceTimersByTime(ms);
    h.fixture.detectChanges();
  };
  const login = () => {
    const form = q('form.rdp-login') as HTMLFormElement;
    const u = form.querySelector('input[name="username"]') as HTMLInputElement;
    const p = form.querySelector('input[name="password"]') as HTMLInputElement;
    u.value = 'alice';
    u.dispatchEvent(new Event('input'));
    p.value = 'pw-qa';
    p.dispatchEvent(new Event('input'));
    h.fixture.detectChanges();
    form.dispatchEvent(new Event('submit', { cancelable: true }));
    h.fixture.detectChanges();
  };
  /** The socket went down and came back: a new tunnel session. */
  const reopen = () => {
    h.opts().onReconnecting?.({ reason: 'close', idleMs: 0, delayMs: 500, attempt: 1 });
    h.opts().onOpen?.({ reconnect: true, attempt: 1 });
    h.opts().onReconnected?.({ attempt: 1 });
    h.fixture.detectChanges();
  };

  /** Destroy the view, then let the TestBed scheduler (its own rAF / 0 ms pair, started by the destroy) run: what is left is ours. */
  const destroyAndFlush = () => {
    h.fixture.destroy();
    vi.advanceTimersByTime(100);
  };

  async function mount(server: Record<string, unknown>, destroyBeforeOpen = false): Promise<void> {
    vi.useRealTimers();
    h = {} as Harness;
    h.send = vi.fn().mockReturnValue(true);
    h.reconnectNow = vi.fn();
    h.close = vi.fn();
    let captured: ReconnectingOptions | null = null;
    h.connect = vi.fn((_p: string, o: ReconnectingOptions) => {
      captured = o;
      return { socket: () => null, send: h.send, isConnected: () => true, reconnectNow: h.reconnectNow, close: h.close };
    });
    h.opts = () => captured as ReconnectingOptions;
    TestBed.resetTestingModule();
    await TestBed.configureTestingModule({
      imports: [VncComponent, TranslateModule.forRoot()],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: ServerService, useValue: { getById: vi.fn().mockReturnValue(of({ id: 's', name: 'S', hostname: 'h', ...server })) } },
        { provide: WebSocketService, useValue: { connectReconnecting: h.connect } },
      ],
    }).compileComponents();
    h.fixture = TestBed.createComponent(VncComponent);
    h.comp = h.fixture.componentInstance;
    h.fixture.componentRef.setInput('clusterId', 'c1');
    h.fixture.componentRef.setInput('serverId', 's');
    vi.useFakeTimers();
    h.fixture.detectChanges(); // ngOnInit: the server loads synchronously, the socket opens in a 0 ms timer
    if (destroyBeforeOpen) return;
    vi.advanceTimersByTime(1);
    h.fixture.detectChanges();
    expect(h.connect).toHaveBeenCalledTimes(1);
    h.opts().onOpen?.({ reconnect: false, attempt: 0 });
    h.fixture.detectChanges();
  }

  beforeEach(() => {
    FakeImage.pending = [];
    blackNext = false;
    vi.stubGlobal('Image', FakeImage);
    urlApi = URL as unknown as Record<string, unknown>;
    urlApi['createObjectURL'] = vi.fn(() => 'blob:x');
    urlApi['revokeObjectURL'] = vi.fn();
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue({
      drawImage: vi.fn(),
      getImageData: vi.fn(() => ({ data: block(blackNext ? 0 : 120) })),
    } as unknown as CanvasRenderingContext2D);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    delete urlApi['createObjectURL'];
    delete urlApi['revokeObjectURL'];
  });

  // ───────────── (2) timers: everything is gone after destroy ─────────────

  describe('no timer is left after destroy', () => {
    const scenarios: Array<[string, Record<string, unknown>, () => void]> = [
      ['legacy, silent (picture deadline armed)', { os: 'linux' }, () => undefined],
      [
        'legacy, frames drawn (monitor running)',
        { os: 'linux' },
        () => {
          deliver(legacyJpeg());
          decodeAll();
          advance(3000);
        },
      ],
      ['legacy, notice shown, then reconnect', { os: 'linux' }, () => {
        advance(LEGACY_FIRST_FRAME_TIMEOUT_MS);
        reopen();
      }],
      ['rdp, login sent (ack + connect deadlines)', { os: 'windows' }, () => login()],
      [
        'rdp, connected (first-frame deadline + focus timer)',
        { os: 'windows' },
        () => {
          login();
          deliver(status({ type: 'rdp_connecting' }));
          deliver(status({ type: 'rdp_connected' }));
        },
      ],
      [
        'rdp, connected, frame drawn, resize debounce pending',
        { os: 'windows' },
        () => {
          login();
          deliver(status({ type: 'rdp_connected' }));
          deliver(bridgeFrame());
          decodeAll();
          advance(2500);
        },
      ],
      ['unknown os, silent', { os: '' }, () => undefined],
      ['unknown os, silent past the notice, login sent', { os: '' }, () => {
        advance(LEGACY_FIRST_FRAME_TIMEOUT_MS);
        login();
      }],
      ['unknown os, bridge status then connected', { os: '' }, () => {
        deliver(status({ type: 'rdp_connecting' }));
        login();
        deliver(status({ type: 'rdp_connected' }));
      }],
    ];
    for (const [name, server, act] of scenarios) {
      it(name, async () => {
        await mount(server);
        act();
        expect(vi.getTimerCount()).toBeGreaterThan(0);
        destroyAndFlush();
        expect(vi.getTimerCount()).toBe(0);
        expect(h.close).toHaveBeenCalledTimes(1);
      });
    }

    it('a destroy BEFORE the deferred socket open opens no socket (a leaked reconnecting socket never ends)', async () => {
      await mount({ os: 'linux' }, true);
      destroyAndFlush();
      vi.advanceTimersByTime(50);
      expect(h.connect).not.toHaveBeenCalled();
    });

    it('a frame decoded after destroy changes nothing and starts no timer', async () => {
      await mount({ os: 'linux' });
      deliver(legacyJpeg());
      destroyAndFlush();
      decodeAll();
      expect(vi.getTimerCount()).toBe(0);
    });
  });

  // ───────────── (4) transitions the author's spec does not pin ─────────────

  describe('transitions', () => {
    it('a frame decoded at the same instant as the deadline: the frame wins in either order', async () => {
      await mount({ os: 'linux' });
      deliver(legacyJpeg()); // arrives at t = 0, decodes at t = 10 s
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS);
      expect(q('[data-testid="vnc-no-frame"]')).not.toBeNull(); // the deadline fired first
      decodeAll();
      expect(q('[data-testid="vnc-no-frame"]')).toBeNull(); // the picture won
      expect(q('[data-testid="vnc-waiting"]')).toBeNull();
      advance(60_000);
      expect(q('[data-testid="vnc-no-frame"]')).toBeNull(); // and nothing comes back
    });

    it('the same on the Remote Desktop path, and a late rdp_connected after the alert does not raise a second one', async () => {
      await mount({ os: 'windows' });
      login();
      deliver(status({ type: 'rdp_connected' }));
      advance(RDP_FIRST_FRAME_TIMEOUT_MS);
      expect(qa('[data-testid="vnc-no-frame"]').length).toBe(1);
      deliver(status({ type: 'rdp_connected' })); // the bridge says it again
      expect(qa('[data-testid="vnc-no-frame"]').length).toBe(1);
      deliver(bridgeFrame());
      decodeAll();
      expect(qa('[data-testid="vnc-no-frame"]').length).toBe(0);
      advance(120_000);
      expect(qa('[data-testid="vnc-no-frame"]').length).toBe(0);
    });

    it('Reconnect on the legacy notice: notice kept, one deadline only, the first frame clears it for good', async () => {
      await mount({ os: 'linux' });
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS);
      (q('[data-testid="vnc-retry"]') as HTMLButtonElement).click();
      expect(h.reconnectNow).toHaveBeenCalledTimes(1);
      reopen();
      expect(qa('[data-testid="vnc-no-frame"]').length).toBe(1);
      for (let i = 0; i < 5; i++) {
        advance(LEGACY_FIRST_FRAME_TIMEOUT_MS);
        reopen(); // a silent agent: a reconnect every 10 s
        expect(qa('[data-testid="vnc-no-frame"]').length).toBe(1);
      }
      deliver(legacyJpeg());
      decodeAll();
      expect(qa('[data-testid="vnc-no-frame"]').length).toBe(0);
      reopen(); // the stream dies and comes back silent: a fresh 10 s, not an instant notice
      expect(qa('[data-testid="vnc-no-frame"]').length).toBe(0);
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS);
      expect(qa('[data-testid="vnc-no-frame"]').length).toBe(1);
    });

    it('the unknown path: a late legacy frame after the login form was offered closes the form and the notice', async () => {
      await mount({ os: '' });
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS);
      expect(q('form.rdp-login')).not.toBeNull();
      deliver(legacyJpeg());
      decodeAll();
      expect(q('form.rdp-login')).toBeNull();
      expect(q('[data-testid="vnc-no-frame"]')).toBeNull();
      expect(q('canvas.vnc-hidden')).toBeNull();
      expect(h.comp.viewerPath()).toBe('legacy');
    });

    it('a login to an unknown-os agent that then streams UNDECODABLE raw frames still ends in a notice (no "waiting" for ever)', async () => {
      await mount({ os: '' });
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS);
      login(); // clears the picture deadline: the login deadlines own the phase
      deliver(legacyJpeg()); // the agent turns out to be a legacy one: the path is decided
      decodeAll(true); // and its frames do not decode
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS + 1000);
      expect(q('[data-testid="vnc-no-frame"]')).not.toBeNull();
      expect(q('[data-testid="vnc-waiting"]')).toBeNull();
    });

    it('the Connect button is disabled while the socket is down and while a login is under way', async () => {
      await mount({ os: 'windows' });
      const button = () => q('form.rdp-login button[type="submit"]') as HTMLButtonElement;
      const user = q('form.rdp-login input[name="username"]') as HTMLInputElement;
      user.value = 'alice';
      user.dispatchEvent(new Event('input'));
      h.fixture.detectChanges();
      expect(button().disabled).toBe(false);
      h.opts().onReconnecting?.({ reason: 'close', idleMs: 0, delayMs: 500, attempt: 1 });
      h.fixture.detectChanges();
      expect(button().disabled).toBe(true); // a login sent into a closed socket would be lost silently
      h.opts().onOpen?.({ reconnect: true, attempt: 1 });
      h.fixture.detectChanges();
      expect(button().disabled).toBe(false);
      login();
      expect(button().disabled).toBe(true);
    });

    it('no "waiting" text while a login offered on the unknown path is under way', async () => {
      await mount({ os: '' });
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS);
      login(); // clears the notice; the login deadlines own the phase
      expect(h.comp.rdpState()).toBe('connecting');
      expect(q('[data-testid="vnc-waiting"]')).toBeNull();
      expect(h.comp.liveState()).toBeNull();
    });

    it('a second login after a session that drew frames and then ended: a session that paints nothing is reported again', async () => {
      await mount({ os: 'windows' });
      login();
      deliver(status({ type: 'rdp_connected' }));
      deliver(bridgeFrame());
      decodeAll();
      deliver(status({ type: 'rdp_error', message: 'session ended' }));
      login(); // the agent allows another login on the same socket
      deliver(status({ type: 'rdp_connecting' }));
      deliver(status({ type: 'rdp_connected' }));
      advance(RDP_FIRST_FRAME_TIMEOUT_MS);
      expect(q('[data-testid="vnc-no-frame"]')).not.toBeNull();
    });

    it('the black hint of a finished session does not stay next to the login form after rdp_error', async () => {
      await mount({ os: 'windows' });
      login();
      deliver(status({ type: 'rdp_connected' }));
      blackNext = true;
      for (let i = 0; i < 4; i++) {
        deliver(bridgeFrame());
        decodeAll();
        advance(2000);
      }
      expect(q('[data-testid="vnc-black-hint"]')).not.toBeNull();
      deliver(status({ type: 'rdp_error', message: 'The session ended' }));
      expect(q('[data-testid="vnc-black-hint"]')).toBeNull();
    });

    it('Reconnect on the Remote Desktop notice returns the login form and no notice', async () => {
      await mount({ os: 'windows' });
      login();
      deliver(status({ type: 'rdp_connected' }));
      advance(RDP_FIRST_FRAME_TIMEOUT_MS);
      (q('[data-testid="vnc-retry"]') as HTMLButtonElement).click();
      reopen();
      expect(q('[data-testid="vnc-no-frame"]')).toBeNull();
      expect(q('form.rdp-login')).not.toBeNull();
      expect(h.comp.rdpState()).toBe('idle');
      advance(120_000);
      expect(q('[data-testid="vnc-no-frame"]')).toBeNull(); // a bridge session arms nothing before its login
    });
  });

  // ───────────── the black test and the frame age: edges the plants found open ─────────────

  describe('black test and frame age edges', () => {
    const blackPx = () => block(0);
    /** A fresh frame, then one sample interval: the sample runs on it. */
    const frameThenSample = () => {
      deliver(legacyJpeg());
      decodeAll();
      advance(2000);
    };

    it('the black run does not carry over a new socket connection', async () => {
      await mount({ os: 'linux' });
      vi.spyOn(h.comp, 'sampleFramePixels').mockImplementation(blackPx);
      deliver(legacyJpeg());
      decodeAll();
      frameThenSample();
      frameThenSample(); // two black samples: no hint yet
      expect(h.comp.blackScreen()).toBe(false);
      reopen(); // a new tunnel session: the count starts again
      deliver(legacyJpeg());
      decodeAll();
      frameThenSample(); // ONE black sample on the new connection
      expect(h.comp.blackScreen()).toBe(false);
      frameThenSample();
      frameThenSample(); // three in a row now
      expect(h.comp.blackScreen()).toBe(true);
    });

    it('an unreadable canvas (no sample) never counts toward the hint', async () => {
      await mount({ os: 'linux' });
      const sample = vi.spyOn(h.comp, 'sampleFramePixels').mockReturnValue(null);
      deliver(legacyJpeg());
      decodeAll();
      for (let i = 0; i < 5; i++) frameThenSample();
      expect(h.comp.blackScreen()).toBe(false);
      expect(q('[data-testid="vnc-black-hint"]')).toBeNull();
      // and unreadable samples are not black samples: ONE black one afterwards is a run of one
      sample.mockImplementation(blackPx);
      frameThenSample();
      expect(h.comp.blackScreen()).toBe(false);
    });

    it('the age of the last picture rounds DOWN to whole seconds (0.5 s is 0, not 1)', async () => {
      await mount({ os: 'linux' });
      deliver(legacyJpeg());
      decodeAll(); // first picture at t = 0: the monitor ticks at 1 s, 2 s, ...
      advance(1500);
      deliver(legacyJpeg());
      decodeAll(); // a picture at t = 1.5 s
      advance(500); // the tick at 2 s sees an age of 0.5 s
      expect(h.comp.lastFrameAgeS()).toBe(0);
    });
  });

  // ───────────── (3) a seeded random walk with invariants ─────────────

  describe('random walk over every event (seeded)', () => {
    const rng = (seed: number) => () => {
      seed = (seed * 1664525 + 1013904223) >>> 0;
      return seed / 4294967296;
    };
    const steps = [1, 400, 999, 2000, 5000, 9999, 10_000, 11_999, 12_000, 15_000, 75_000];

    function invariants(where: string): void {
      const c = h.comp;
      const alerts = qa('[data-testid="vnc-no-frame"]').length;
      const ctx = `${where} path=${c.viewerPath()} state=${c.rdpState()} problem=${c.frameProblem()} frame=${c.hasFrame()} live=${c.liveState()}`;
      expect(alerts, `at most one picture alert; ${ctx}`).toBeLessThanOrEqual(1);
      expect(alerts === 1, `alert iff frameProblem; ${ctx}`).toBe(c.frameProblem() !== 'none');
      if (c.hasFrame()) expect(c.frameProblem(), `no alert after a picture; ${ctx}`).toBe('none');
      if (c.liveState() === 'waiting') {
        expect(c.frameProblem(), `no "waiting" under an alert; ${ctx}`).toBe('none');
        expect(c.hasFrame(), `no "waiting" after a picture; ${ctx}`).toBe(false);
        expect(c.connected(), `no "waiting" without a socket; ${ctx}`).toBe(true);
      }
      expect(q('[data-testid="vnc-waiting"]') !== null, `waiting text iff liveState; ${ctx}`).toBe(c.liveState() === 'waiting');
      expect(qa('[data-testid="vnc-live"]').length).toBe(1);
      if (c.rdpState() === 'connected') expect(q('form.rdp-login'), `no form on a live desktop; ${ctx}`).toBeNull();
      if (c.viewerPath() === 'legacy' && !c.bridgeOffered()) expect(q('form.rdp-login'), `no login form on the legacy path; ${ctx}`).toBeNull();
      expect(vi.getTimerCount(), `timers stay bounded; ${ctx}`).toBeLessThanOrEqual(14);
    }

    for (const os of ['linux', 'Windows 11 Pro', '']) {
      it(`os ${JSON.stringify(os)}: 40 walks of 45 events`, { timeout: 280_000 }, async () => {
        for (let seed = 1; seed <= 40; seed++) {
          const rand = rng(seed * 7919 + os.length);
          await mount({ os });
          const trace: string[] = [];
          let over = false;
          for (let i = 0; i < 45 && !over; i++) {
            const e = Math.floor(rand() * 15);
            const form = q('form.rdp-login');
            switch (e) {
              case 0: trace.push('reopen'); reopen(); break;
              case 1: trace.push('drop'); h.opts().onReconnecting?.({ reason: 'close', idleMs: 0, delayMs: 1, attempt: 1 }); h.fixture.detectChanges(); break;
              case 2: trace.push('legacyFrame'); deliver(legacyJpeg()); break;
              case 3: trace.push('bridgeFrame'); deliver(bridgeFrame()); break;
              case 4: trace.push('decode'); decodeAll(); break;
              case 5: trace.push('decodeFail'); decodeAll(true); break;
              case 6: trace.push('connecting'); deliver(status({ type: 'rdp_connecting' })); break;
              case 7: trace.push('connected'); deliver(status({ type: 'rdp_connected' })); break;
              case 8: trace.push('rdp_error'); deliver(status({ type: 'rdp_error', message: 'x' })); break;
              case 9: trace.push('login'); if (form) login(); break;
              case 10: trace.push('retryClick'); (q('[data-testid="vnc-retry"]') as HTMLButtonElement | null)?.click(); break;
              case 11: trace.push('empty'); deliver(new ArrayBuffer(0)); break;
              case 12: trace.push('garbage'); deliver(new Uint8Array([0x55, 1, 2]).buffer); break;
              case 13: blackNext = !blackNext; trace.push('black=' + blackNext); break;
              default:
                if (rand() < 0.06) { trace.push('ended'); h.opts().onSessionEnded?.(); over = true; }
                break;
            }
            const dt = steps[Math.floor(rand() * steps.length)];
            trace.push('+' + dt);
            advance(dt);
            invariants(`seed ${seed} step ${i} [${trace.slice(-6).join(' ')}]`);
          }
          // a quiet minute: nothing may be left waiting while the socket is up
          if (!over) {
            advance(200_000);
            const c = h.comp;
            expect(c.liveState() === 'waiting', `"waiting" must not stick; seed ${seed} path=${c.viewerPath()} state=${c.rdpState()} trace ${trace.join(' ')}`).toBe(false);
          }
          destroyAndFlush();
          expect(vi.getTimerCount(), `seed ${seed}: no timer after destroy`).toBe(0);
        }
      });
    }
  });
});

// ───────────── (5) the viewer's options on the real WebSocketService ─────────────

describe('real WebSocketService + viewer options on a silent pipeline (VEZHA-26 R4v-2)', () => {
  class FakeSocket {
    static readonly CONNECTING = 0;
    static readonly OPEN = 1;
    static readonly CLOSING = 2;
    static readonly CLOSED = 3;
    static instances: FakeSocket[] = [];
    readyState = FakeSocket.CONNECTING;
    binaryType = '';
    onopen: (() => void) | null = null;
    onclose: ((ev?: unknown) => void) | null = null;
    onmessage: ((ev: unknown) => void) | null = null;
    onerror: (() => void) | null = null;
    constructor(public url: string) {
      FakeSocket.instances.push(this);
    }
    send(): void {
      /* the keepalive */
    }
    close(code?: number, reason?: string): void {
      if (this.readyState === FakeSocket.CLOSED) return;
      this.readyState = FakeSocket.CLOSED;
      this.onclose?.({ code: code ?? 1005, reason: reason ?? '' });
    }
    accept(): void {
      this.readyState = FakeSocket.OPEN;
      this.onopen?.();
    }
    message(data: ArrayBuffer): void {
      this.onmessage?.({ data } as MessageEvent);
    }
  }

  /** The opens the service made in `seconds` of silence, with the options given. */
  async function opensInSilence(opts: ReconnectingOptions, seconds: number, startedFrame: boolean): Promise<number> {
    FakeSocket.instances = [];
    const fetchMock = vi.fn(() => Promise.resolve({ status: 200, ok: true, headers: new Headers(), body: null }));
    vi.stubGlobal('fetch', fetchMock);
    vi.stubGlobal('WebSocket', FakeSocket);
    vi.useFakeTimers();
    TestBed.resetTestingModule();
    TestBed.configureTestingModule({
      providers: [WebSocketService, { provide: AuthService, useValue: { silentRefresh: vi.fn(async () => true) } }],
    });
    const conn = TestBed.inject(WebSocketService).connectReconnecting('/api/clusters/c/servers/s/vnc', opts);
    let handled = 0;
    for (let t = 0; t < seconds; t++) {
      await vi.advanceTimersByTimeAsync(1000);
      const last = FakeSocket.instances[FakeSocket.instances.length - 1];
      if (last && last.readyState === FakeSocket.CONNECTING) {
        last.accept();
        if (startedFrame) last.message(new ArrayBuffer(0)); // the agent's empty `Started`, relayed by the backend
      }
      handled = FakeSocket.instances.length;
    }
    conn.close();
    return handled;
  }

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  // the options of the viewer, as vnc.component.ts builds them for the path
  const viewerOptions = (path: 'legacy' | 'rdp'): ReconnectingOptions => ({
    staleThresholdMs: path === 'legacy' ? 15_000 : 120_000,
    ...(path === 'legacy' ? {} : { firstByteTimeoutMs: 0 }),
    clientKeepaliveMs: 20_000,
    accessProbeUrl: '/api/clusters/c/servers/s',
  });
  // what the viewer used for a Windows server before R4v-2: the stale 120 s and the service default first-byte 10 s
  const oldWindowsOptions: ReconnectingOptions = {
    staleThresholdMs: 120_000,
    clientKeepaliveMs: 20_000,
    accessProbeUrl: '/api/clusters/c/servers/s',
  };

  it('OLD options, the agent sends its empty Started frame and then nothing: no 10 s loop (one open in 100 s)', async () => {
    expect(await opensInSilence(oldWindowsOptions, 100, true)).toBe(1);
  });

  it('OLD options, nothing at all arrives (a dead pipeline): a reconnect about every 10 s', async () => {
    const opens = await opensInSilence(oldWindowsOptions, 100, false);
    expect(opens).toBeGreaterThanOrEqual(8);
  });

  it('NEW options (Windows / unknown path), Started then silence: the stale watchdog reconnects after 120 s (not before)', async () => {
    expect(await opensInSilence(viewerOptions('rdp'), 115, true)).toBe(1);
    expect(await opensInSilence(viewerOptions('rdp'), 130, true)).toBe(2);
  });

  it('NEW options, nothing at all arrives (a dead pipeline): noticed only by the 120 s stale watchdog', async () => {
    // no byte ever arrives, so lastRxAt is the open: the first cut is at ~125 s
    expect(await opensInSilence(viewerOptions('rdp'), 100, false)).toBe(1);
  });

  it('the legacy options are unchanged: a stalled stream is cut after 15-20 s', async () => {
    expect(await opensInSilence(viewerOptions('legacy'), 40, true)).toBeGreaterThanOrEqual(2);
  });
});
