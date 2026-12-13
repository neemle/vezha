import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { TranslateModule } from '@ngx-translate/core';
import { of } from 'rxjs';
import {
  VncComponent,
  BACK_RESUME_WAIT_MS,
  LEGACY_FIRST_FRAME_TIMEOUT_MS,
  RDP_LOGIN_ACK_TIMEOUT_MS,
  agentVersionBefore,
  BRIDGE_MIN_AGENT_VERSION,
} from './vnc.component';
import { ServerService } from '../../core/api/server.service';
import { WebSocketService, ReconnectingOptions } from '../../core/services/websocket.service';

/**
 * VEZHA-26 E-VIEW QA: attacks on the capability hello that the author's specs do not make: odd
 * version strings, hostile hello fields (prototype keys, markup, huge values, wrong types), a
 * second hello after the picture is up, a reconnect that finds another kind of agent, a flood of
 * hellos. Same harness as `vnc.hello.spec.ts` (fake timers per spec, `Image` as a global).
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

describe('agentVersionBefore: odd strings (VEZHA-26 E-VIEW QA)', () => {
  const min = BRIDGE_MIN_AGENT_VERSION;
  it.each([
    ['0.8.35', true],
    ['v0.8.35', true],
    ['0.8.35-rc1', true],
    ['0.8.35+build.7', true],
    ['0.8.35.9', true],
    ['0.8.035', true],
    ['00.08.0035', true],
    ['0.8.36-rc1', false], // a release candidate OF 0.8.36 is not before 0.8.36 by this rule
    ['0.8.36', false],
    ['0.8.100', false],
    ['0.8.1000000', false],
    ['0.9.0', false],
    ['10.0.0', false],
    ['0.0.0', true],
    ['0.8.99999999999999999999999', false], // beyond 2^53: still "larger"
    ['99999999999999999999.0.0', false],
    ['  v0.8.35  ', true],
    ['\n0.8.35\n', true],
    // not versions: nothing is claimed
    ['V0.8.35', false], // a capital V is not accepted
    ['v 0.8.35', false],
    ['0.8', false],
    ['0.8.', false],
    ['0.8.x', false],
    ['-0.8.35', false],
    ['.0.8.35', false],
    ['０.８.３５', false], // full-width digits
    ['٠.٨.٣٥', false], // Arabic-Indic digits
    ['0.8.35\u0000', true], // text after a valid prefix: the prefix decides
    ['\u0000 0.8.35', false],
    ['version 0.8.35', false],
    ['', false],
  ])('%j -> before %s', (v, want) => {
    expect(agentVersionBefore(v, min)).toBe(want);
  });

  it('never throws, whatever the input', () => {
    for (const v of ['x'.repeat(1_000_000), '9'.repeat(100_000) + '.1.1', '\uD800', '0.8.35' + '‮'.repeat(1000)]) {
      expect(() => agentVersionBefore(v, min)).not.toThrow();
    }
  });
});

describe('VncComponent: the hello under attack (VEZHA-26 E-VIEW QA)', () => {
  let fixture: ComponentFixture<VncComponent>;
  let comp: VncComponent;
  let opts: ReconnectingOptions;
  let connect: ReturnType<typeof vi.fn>;
  let send: ReturnType<typeof vi.fn>;
  let reconnectNow: ReturnType<typeof vi.fn>;
  let urlApi: Record<string, unknown>;
  let drawImage: ReturnType<typeof vi.fn>;

  const el = () => fixture.nativeElement as HTMLElement;
  const q = (sel: string) => el().querySelector(sel);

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
  const advance = (ms: number) => {
    vi.advanceTimersByTime(ms);
    fixture.detectChanges();
  };
  const sentJson = (): Array<{ type: string }> =>
    send.mock.calls
      .map((c) => c[0] as Uint8Array)
      .filter((b) => b.length > 0 && b[0] === 0x7b)
      .map((b) => JSON.parse(new TextDecoder().decode(b)) as { type: string });
  const probes = () => sentJson().filter((m) => m.type === 'vnc_probe');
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

  // ───────────────────────────── hostile hello fields ─────────────────────────────

  describe('hostile fields', () => {
    it('prototype keys in a hello decide nothing (JSON.parse makes an OWN __proto__, never the prototype)', async () => {
      await mountWindows();
      deliver(tagged(0x03, '{"type":"vnc_hello","__proto__":{"capture":"none","rdp_bridge":"available"}}'));
      expect(comp.agentCaps()).toBeNull();
      deliver(tagged(0x03, '{"type":"vnc_hello","constructor":{"prototype":{"capture":"none"}}}'));
      expect(comp.agentCaps()).toBeNull();
      expect(({} as Record<string, unknown>)['capture']).toBeUndefined();
    });

    it('a boolean or a nested value where a string is required is ignored, and the probe goes on', async () => {
      await mountWindows();
      for (const bad of [true, false, ['available'], { v: 'available' }]) {
        deliver(hello('legacy', bad));
        expect(comp.agentCaps(), JSON.stringify(bad)).toBeNull();
      }
      for (const bad of [['legacy'], { v: 'legacy' }, true, 'legacy ', ' legacy', 'legacy\n']) {
        deliver(hello(bad, 'available'));
        expect(comp.agentCaps(), JSON.stringify(bad)).toBeNull();
      }
      advance(1_500);
      expect(probes().length).toBe(2);
    });

    it('markup in the agent version and os is never an element, in the hello or in the server record', async () => {
      const evil = '<img src=x onerror="window.__eviewxss=1"><script>window.__eviewxss=2</script>';
      await mount({ os: 'Windows 11 Pro', agentVersion: `0.8.35 ${evil}` });
      deliver(hello('legacy', 'available', { agent_version: evil, os: evil }));
      expect(el().querySelector('img')).toBeNull();
      // a no-hello pre-bridge note renders the SERVER's agent version
      TestBed.resetTestingModule();
      await mount({ os: 'Windows 11 Pro', agentVersion: `0.8.35 ${evil}` });
      paintLegacy();
      expect(q('[data-testid="agent-predates-bridge"]')).not.toBeNull();
      expect(el().querySelector('img')).toBeNull();
      expect(el().querySelector('script')).toBeNull();
      expect((window as unknown as Record<string, unknown>)['__eviewxss']).toBeUndefined();
    });

    it('a hello of 8 MB of text is bounded and does not throw or stall', async () => {
      await mountWindows();
      const big = 'A'.repeat(8 * 1024 * 1024);
      const t0 = Date.now();
      expect(() => deliver(hello('legacy', 'available', { agent_version: big, os: big }))).not.toThrow();
      expect(Date.now() - t0).toBeLessThan(5_000);
      expect(comp.agentCaps()!.version.length).toBeLessThanOrEqual(303);
      expect(comp.agentCaps()!.os.length).toBeLessThanOrEqual(303);
    });

    it('deeply nested JSON in a hello does not throw out of the message handler', async () => {
      await mountWindows();
      const deep = '['.repeat(50_000) + ']'.repeat(50_000);
      expect(() => deliver(tagged(0x03, `{"type":"vnc_hello","capture":"legacy","rdp_bridge":"available","x":${deep}}`))).not.toThrow();
    });

    it('a 0x03 message of invalid UTF-8 is ignored without throwing', async () => {
      await mountWindows();
      expect(() => deliver(tagged(0x03, new Uint8Array([0xff, 0xfe, 0x7b, 0x80])))).not.toThrow();
      expect(comp.agentCaps()).toBeNull();
    });

    it('a flood of 5000 hellos neither leaks timers nor re-sends probes nor re-arms the picture alert', async () => {
      await mountWindows();
      deliver(hello('legacy', 'available'));
      paintLegacy();
      const timers = vi.getTimerCount();
      for (let i = 0; i < 5_000; i++) opts.onMessage?.({ data: hello('legacy', 'available') } as MessageEvent);
      fixture.detectChanges();
      expect(vi.getTimerCount()).toBeLessThanOrEqual(timers);
      advance(120_000);
      expect(probes().length).toBe(1);
      expect(comp.frameProblem()).toBe('none');
    });
  });

  // ───────────────────────────── a second hello, a different agent ─────────────────────────────

  describe('a second hello and a changed agent', () => {
    it('a duplicate hello after the picture is up never produces a "no picture" alert on a still desktop', async () => {
      await mountWindows();
      deliver(hello('legacy', 'available'));
      paintLegacy();
      expect(comp.hasFrame()).toBe(true);
      deliver(hello('legacy', 'available')); // the answer to a re-sent probe that arrives late
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS * 3);
      expect(comp.frameProblem()).toBe('none');
    });

    it('a service agent that comes back as a user session (reconnect): the stale hello is replaced and its desktop is drawn', async () => {
      await mountWindows();
      deliver(hello('none', 'available'));
      expect(comp.viewerPath()).toBe('rdp');
      reopen();
      // between the reconnect and the new hello the old answer stands, raw frames are not drawn
      deliver(new Uint8Array([0xff, 0xd8, 0xff, 0xd9]).buffer);
      expect(FakeImage.pending.length).toBe(0);
      deliver(hello('legacy', 'available'));
      expect(comp.viewerPath()).toBe('legacy');
      paintLegacy();
      expect(comp.hasFrame()).toBe(true);
      expect(drawImage).toHaveBeenCalled();
      expect(q('form.rdp-login')).toBeNull();
      advance(60_000);
      expect(comp.frameProblem()).toBe('none');
    });

    it('a user-session agent that comes back as a service: the stale picture is not kept, the form is offered', async () => {
      await mountWindows();
      deliver(hello('legacy', 'available'));
      paintLegacy();
      reopen();
      deliver(hello('none', 'available'));
      expect(comp.viewerPath()).toBe('rdp');
      expect(comp.hasFrame()).toBe(false);
      expect(q('form.rdp-login')).not.toBeNull();
      expect(q('canvas.vnc-hidden')).not.toBeNull();
      advance(120_000);
      expect(comp.frameProblem()).toBe('none'); // a bridge agent owes no picture before its login
    });

    it('a reconnect to an agent that never answers (downgraded to a build without the hello) keeps the old answer: the viewer still shows a way in', async () => {
      await mountWindows();
      deliver(hello('none', 'available'));
      reopen();
      advance(60_000);
      expect(comp.viewerPath()).toBe('rdp');
      expect(q('form.rdp-login')).not.toBeNull();
    });

    it('without a hello, raw frames then a reconnect to a silent agent (a service took over): the sign-in stays reachable', async () => {
      await mountWindows();
      paintLegacy();
      expect(comp.viewerPath()).toBe('legacy');
      reopen();
      advance(LEGACY_FIRST_FRAME_TIMEOUT_MS + 1_000);
      expect(q('[data-testid="vnc-open-login"]') ?? q('form.rdp-login')).not.toBeNull();
    });

    it('a hello that flips the path during a login that then fails keeps the failure visible (form and error)', async () => {
      await mountWindows();
      const form = () => q('form.rdp-login') as HTMLFormElement;
      deliver(hello('none', 'available'));
      const u = form().querySelector('input[name="username"]') as HTMLInputElement;
      const p = form().querySelector('input[name="password"]') as HTMLInputElement;
      u.value = 'alice';
      u.dispatchEvent(new Event('input'));
      p.value = 'wrong';
      p.dispatchEvent(new Event('input'));
      fixture.detectChanges();
      form().dispatchEvent(new Event('submit', { cancelable: true }));
      fixture.detectChanges();
      expect(comp.rdpState()).toBe('connecting');
      deliver(hello('legacy', 'available')); // flips the path while the login runs
      deliver(status({ type: 'rdp_error', code: 'auth', message: 'logon failure' }));
      expect(comp.rdpState()).toBe('error');
      expect(q('form.rdp-login')).not.toBeNull();
      advance(RDP_LOGIN_ACK_TIMEOUT_MS * 2);
      expect(comp.rdpState()).toBe('error');
    });
  });

  // ───────────────────────────── a failed sign-in beside the desktop ─────────────────────────────

  describe('after a failed sign-in of a user-session agent', () => {
    /**
     * QA F3 (see `hello_qa_tests.rs` in the agent): the agent stops the desktop stream when a
     * sign-in STARTS; since VEZHA-26 E-VIEW-2 it starts it again when the bridge ends, but an agent
     * from before that fix never does, and its heartbeat (an empty frame every 15 s) keeps the
     * stall watchdog quiet. "Back to the screen" then showed the last frame as if it were live (a
     * `it.fails` case until the fix). Now the viewer does not present it as live: it asks for a new
     * session. (The rest of the E-VIEW-2 cases are in `vnc.eview2.spec.ts`.)
     */
    it('QA F3 (was an expected failure): "Back to the screen" after a failed sign-in, with an agent that does not resume its stream, asks for a new session', async () => {
      await mountWindows();
      deliver(hello('legacy', 'available'));
      paintLegacy();
      comp.openLogin();
      fixture.detectChanges();
      const form = q('form.rdp-login') as HTMLFormElement;
      const u = form.querySelector('input[name="username"]') as HTMLInputElement;
      const p = form.querySelector('input[name="password"]') as HTMLInputElement;
      u.value = 'alice';
      u.dispatchEvent(new Event('input'));
      p.value = 'wrong';
      p.dispatchEvent(new Event('input'));
      fixture.detectChanges();
      form.dispatchEvent(new Event('submit', { cancelable: true }));
      deliver(status({ type: 'rdp_connecting' }));
      deliver(status({ type: 'rdp_error', code: 'auth', message: 'logon failure' }));
      // what the agent did: no raw frame after the failure (only its heartbeat, below)
      deliver(new ArrayBuffer(0));
      expect(reconnectNow).not.toHaveBeenCalled();
      comp.closeLogin();
      fixture.detectChanges();
      // E-VIEW-3 (QA F-QA-5): a click this soon after the failure waits for the restarted stream
      advance(BACK_RESUME_WAIT_MS);
      expect(reconnectNow, 'a picture older than the sign-in is not shown as live').toHaveBeenCalledTimes(1);
    });
  });

  // ───────────────────────────── the probe schedule ─────────────────────────────

  describe('the probe schedule under reconnect storms', () => {
    it('ten reconnects in a second leave only the timers of the last connection', async () => {
      await mountWindows();
      for (let i = 0; i < 10; i++) {
        advance(100);
        reopen();
      }
      advance(60_000);
      // 1 (first open) + 10 (reopens) + the two re-sends of the LAST connection only
      expect(probes().length).toBe(1 + 10 + 2);
    });

    it('a hello answered in the same tick as the re-send leaves no second probe pending', async () => {
      await mountWindows();
      advance(1_499);
      deliver(hello('legacy', 'available'));
      advance(60_000);
      expect(probes().length).toBe(1);
    });
  });
});
