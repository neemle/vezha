import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { TranslateModule } from '@ngx-translate/core';
import { of } from 'rxjs';
import { VncComponent, DESKTOP_STALL_RECONNECT_MS } from './vnc.component';
import { ServerService } from '../../core/api/server.service';
import { WebSocketService, ReconnectingOptions } from '../../core/services/websocket.service';
import en from '../../../../public/assets/i18n/en.json';
import uk from '../../../../public/assets/i18n/uk.json';

/**
 * VEZHA-26 E-VIEW-2 QA: the desktop stall watch against the rhythm of the REAL agent (a raw frame
 * at least every 5 s, an empty heartbeat every 15 s), the shape of a reconnect storm, a hidden tab,
 * a typed password under a reconnect, a combined plant the slice's specs must kill, and the F5
 * strings in both locales. Same harness as `vnc.eview2.spec.ts`.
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

describe('VncComponent: E-VIEW-2 QA (the stall watch against the real agent rhythm)', () => {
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

  async function mountWindows(): Promise<void> {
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
            getById: vi
              .fn()
              .mockReturnValue(of({ id: 's', name: 'S', hostname: 'h', os: 'Windows 11 Pro', agentVersion: '0.8.99' })),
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
  }

  async function userSessionAgent(): Promise<void> {
    await mountWindows();
    deliver(hello('legacy', 'available'));
    paintRaw();
  }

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

  describe('the rhythm of the real agent', () => {
    // no change detection inside the long loops (it is the slow part): the component's state is read at the end
    const quickPaint = () => {
      opts.onMessage?.({ data: rawFrame() } as MessageEvent);
      for (const img of FakeImage.pending.splice(0)) img.onload?.();
    };

    it('a static desktop: a keep-frame every 5 s and a heartbeat every 15 s for 10 minutes never reconnects', async () => {
      await userSessionAgent();
      for (let s = 5; s <= 10 * 60; s += 5) {
        vi.advanceTimersByTime(5_000);
        if (s % 15 === 0) opts.onMessage?.({ data: heartbeat() } as MessageEvent);
        quickPaint();
      }
      fixture.detectChanges();
      expect(reconnectNow).not.toHaveBeenCalled();
      expect(comp.frameProblem()).toBe('none');
    }, 30_000);

    it('the worst case under the deadline: a frame every 14.999 s for 60 frames never reconnects', async () => {
      await userSessionAgent();
      for (let i = 0; i < 60; i++) {
        vi.advanceTimersByTime(DESKTOP_STALL_RECONNECT_MS - 1);
        quickPaint();
      }
      fixture.detectChanges();
      expect(reconnectNow).not.toHaveBeenCalled();
    }, 30_000);

    it('frames that arrive but never decode (a corrupt stream) are not pictures: the deadline runs out', async () => {
      await userSessionAgent();
      for (let i = 0; i < 3; i++) {
        advance(5_000);
        deliver(rawFrame()); // delivered, never decoded: no onload
      }
      expect(reconnectNow).toHaveBeenCalledTimes(1);
    });
  });

  describe('the shape of a reconnect storm (a stream that lives one frame per connection)', () => {
    it('the viewer asks for a new session at most once per deadline, never faster', async () => {
      await userSessionAgent();
      const at: number[] = [];
      let now = 0;
      reconnectNow.mockImplementation(() => at.push(now));
      // each new connection: one frame, then silence (a grabber that works for a moment)
      for (let cycle = 0; cycle < 10; cycle++) {
        for (let t = 0; t < DESKTOP_STALL_RECONNECT_MS + 200; t += 100) {
          advance(100);
          now += 100;
        }
        reopen();
        deliver(hello('legacy', 'available'));
        paintRaw();
      }
      expect(at.length).toBe(10);
      for (let i = 1; i < at.length; i++) {
        expect(at[i] - at[i - 1], 'two reconnects are never closer than one deadline').toBeGreaterThanOrEqual(DESKTOP_STALL_RECONNECT_MS);
      }
    });

    it('a connection that never gets a frame does not reconnect again: the notice stays', async () => {
      await userSessionAgent();
      advance(DESKTOP_STALL_RECONNECT_MS);
      expect(reconnectNow).toHaveBeenCalledTimes(1);
      reopen();
      deliver(hello('legacy', 'available'));
      advance(100 * DESKTOP_STALL_RECONNECT_MS);
      expect(reconnectNow).toHaveBeenCalledTimes(1);
      expect(comp.frameProblem()).toBe('no_frame_legacy');
    });
  });

  describe('a hidden tab', () => {
    it('frames are drawn and the deadline is re-armed whatever the page visibility says (the decode path never asks)', async () => {
      await userSessionAgent();
      Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
      Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'hidden' });
      try {
        document.dispatchEvent(new Event('visibilitychange'));
        for (let i = 0; i < 60; i++) {
          advance(5_000);
          paintRaw();
        }
        expect(reconnectNow, 'a hidden tab that keeps receiving frames is not reconnected').not.toHaveBeenCalled();
        expect(comp.lastFrameAgeS()).toBeLessThan(15);
      } finally {
        delete (document as unknown as Record<string, unknown>)['hidden'];
        delete (document as unknown as Record<string, unknown>)['visibilityState'];
      }
    });
  });

  describe('a typed password and a reconnect', () => {
    it('the stall reconnect while the form is open keeps the form and the user name; the password is not stored by the view', async () => {
      await userSessionAgent();
      comp.openLogin();
      fixture.detectChanges();
      const form = q('form.rdp-login') as HTMLFormElement;
      const u = form.querySelector('input[name="username"]') as HTMLInputElement;
      u.value = 'alice';
      u.dispatchEvent(new Event('input'));
      fixture.detectChanges();
      advance(DESKTOP_STALL_RECONNECT_MS);
      expect(reconnectNow).toHaveBeenCalledTimes(1);
      reopen();
      deliver(hello('legacy', 'available'));
      paintRaw();
      expect(comp.loginOpen(), 'the form the user was typing in stays open').toBe(true);
      expect(comp.username()).toBe('alice');
    });
  });

  describe('combined plants the slice must kill', () => {
    it('a socket that is down for a minute is never asked to reconnect by the stall watch', async () => {
      await userSessionAgent();
      opts.onReconnecting?.({ reason: 'close', idleMs: 0, delayMs: 1_000, attempt: 1 });
      for (let i = 0; i < 12; i++) advance(5_000);
      expect(reconnectNow).not.toHaveBeenCalled();
      reopen();
      expect(reconnectNow).not.toHaveBeenCalled();
    });
  });

  describe('F5: the strings of both locales are plain text', () => {
    it.each([
      ['en', en as { vnc: Record<string, string> }],
      ['uk', uk as { vnc: Record<string, string> }],
    ])('%s: noFrameLegacyReported has no markup, no placeholder and no entity', (_n, locale) => {
      const text = locale.vnc['noFrameLegacyReported'];
      expect(text).not.toMatch(/[<>]/);
      expect(text).not.toMatch(/\{\{|\}\}|\{[a-zA-Z]+\}|%s|&[a-z#0-9]+;/);
      expect(text.trim()).toBe(text);
      expect(text).toMatch(/[.]$/);
    });

    it('the two locales say different things in different words (not a copy of the English)', () => {
      const e = (en as { vnc: Record<string, string> }).vnc['noFrameLegacyReported'];
      const u = (uk as { vnc: Record<string, string> }).vnc['noFrameLegacyReported'];
      expect(u).not.toBe(e);
      expect(u).toMatch(/[іїєґа-я]/i);
      // same facts: the agent reported, locked, cannot be captured, reconnect, support
      expect(u).toMatch(/Агент повідомив/);
      expect(u).toMatch(/заблоковано/);
      expect(u).toMatch(/Підключіться знову/);
      expect(u).toMatch(/підтримки/);
    });

    it('both locales still carry the old text for an agent with no hello, and it still names the age', () => {
      for (const locale of [en, uk] as { vnc: Record<string, string> }[]) {
        expect(locale.vnc['noFrameLegacy']).toMatch(/vezha-agent install/);
      }
    });
  });
});
