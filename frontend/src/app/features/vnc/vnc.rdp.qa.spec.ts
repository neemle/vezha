import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { TranslateModule } from '@ngx-translate/core';
import { of } from 'rxjs';
import { VncComponent, RDP_LOGIN_ACK_TIMEOUT_MS, RDP_CONNECT_TIMEOUT_MS, VNC_PROBE_RETRY_MS } from './vnc.component';
import { ServerService } from '../../core/api/server.service';
import { WebSocketService, ReconnectingOptions } from '../../core/services/websocket.service';
import uk from '../../../../public/assets/i18n/uk.json';
import en from '../../../../public/assets/i18n/en.json';

/**
 * VEZHA-26 R4v independent QA (run8-r4v-qa): extra cases for mutants the author's spec
 * does not kill, plus the display-text gaps found in review. The former `it.fails` cases pinned a
 * gap of the implementation; the gaps are fixed and they are now plain `it`s (they were
 * flipped when the fix landed).
 */
describe('VncComponent Windows RDP viewer QA (VEZHA-26 R4v)', () => {
  let fixture: ComponentFixture<VncComponent>;
  let comp: VncComponent;
  let opts: ReconnectingOptions;
  let connect: ReturnType<typeof vi.fn>;
  let send: ReturnType<typeof vi.fn>;

  const el = () => fixture.nativeElement as HTMLElement;
  const q = (sel: string) => el().querySelector(sel);
  const tagged = (tag: number, body: string): ArrayBuffer => {
    const bytes = new TextEncoder().encode(body);
    const out = new Uint8Array(1 + bytes.length);
    out[0] = tag;
    out.set(bytes, 1);
    return out.buffer;
  };
  const status = (obj: unknown) => tagged(0x03, JSON.stringify(obj));
  const deliver = (data: ArrayBuffer) => {
    opts.onMessage?.({ data } as MessageEvent);
    fixture.detectChanges();
  };
  const login = (user = 'alice', pass = 'pw-QA') => {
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
  const errText = () => q('[data-testid="rdp-error"]')!.textContent!;

  beforeEach(async () => {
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
        { provide: ServerService, useValue: { getById: vi.fn().mockReturnValue(of({ id: 's', name: 'S', hostname: 'h', os: 'windows' })) } },
        { provide: WebSocketService, useValue: { connectReconnecting: connect } },
      ],
    }).compileComponents();
    fixture = TestBed.createComponent(VncComponent);
    comp = fixture.componentInstance;
    fixture.componentRef.setInput('clusterId', 'c1');
    fixture.componentRef.setInput('serverId', 's');
    fixture.detectChanges();
    await vi.waitFor(() => expect(connect).toHaveBeenCalledTimes(1));
    opts.onOpen?.({ reconnect: false, attempt: 0 });
    fixture.detectChanges();
    vi.useFakeTimers();
  }, 60_000);

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  describe('display text bounds', () => {
    it('the cap is exact: 300 characters pass untouched, 301 become 300 plus an ellipsis', () => {
      login();
      deliver(status({ type: 'rdp_error', message: 'x'.repeat(300) }));
      expect(errText()).toBe('x'.repeat(300));
      deliver(status({ type: 'rdp_error', message: 'x'.repeat(301) }));
      expect(errText()).toBe(`${'x'.repeat(300)}...`);
    });

    it('DEL (0x7f) is dropped', () => {
      login();
      deliver(status({ type: 'rdp_error', message: 'a\u007fb' }));
      expect(errText()).not.toContain('\u007f');
    });

    it('arrays, objects, numbers and __proto__ payloads are rejected as text (generic message)', () => {
      login();
      for (const message of [['a'], { a: 1 }, 42, true, null]) {
        deliver(status({ type: 'rdp_error', message }));
        expect(errText()).toBe('Remote Desktop connection failed');
      }
      // a raw JSON object with an own "__proto__" key (JSON.parse creates it as an own property)
      deliver(tagged(0x03, '{"type":"rdp_error","message":{"__proto__":{"x":1}},"code":["E"]}'));
      expect(errText()).toBe('Remote Desktop connection failed');
      deliver(tagged(0x03, '{"type":"rdp_error","__proto__":{"message":"polluted"}}'));
      expect(errText()).toBe('Remote Desktop connection failed');
      expect(({} as Record<string, unknown>)['message']).toBeUndefined();
    });

    it('a numeric code is ignored while a string message still shows', () => {
      login();
      deliver(status({ type: 'rdp_error', code: 5, message: 'Access denied' }));
      expect(errText()).toBe('Access denied');
    });

    // FIXED (finding F1): C0, DEL, C1, separators, bidi and zero-width are removed. These are not markup (text
    // interpolation is safe) but they let the agent reorder / hide displayed text.
    it('C1 control characters are dropped', () => {
      login();
      deliver(status({ type: 'rdp_error', message: 'a\u0085b\u009bc' }));
      expect(errText()).not.toMatch(/[\u0080-\u009f]/);
    });
    it('line and paragraph separators U+2028 / U+2029 are dropped', () => {
      login();
      deliver(status({ type: 'rdp_error', message: 'a\u2028b\u2029c' }));
      expect(errText()).not.toMatch(/[\u2028\u2029]/);
    });
    it('bidi overrides and isolates (U+202A-202E, U+2066-2069) are dropped', () => {
      login();
      deliver(status({ type: 'rdp_error', message: 'Logon failure \u202eexe.txt\u202c \u2066x\u2069' }));
      expect(errText()).not.toMatch(/[\u202a-\u202e\u2066-\u2069]/);
    });
    it('zero-width characters (U+200B-200F, U+2060, U+FEFF) are dropped', () => {
      login();
      deliver(status({ type: 'rdp_error', message: 'pa\u200bss\u200dwo\u2060rd\ufeff' }));
      expect(errText()).not.toMatch(/[\u200b-\u200f\u2060\ufeff]/);
    });
  });

  describe('timers', () => {
    it('a reconnect while still connecting returns the form, hints "sign in again" and leaves no deadline', () => {
      login();
      expect(comp.rdpState()).toBe('connecting');
      opts.onOpen?.({ reconnect: true, attempt: 1 });
      fixture.detectChanges();
      expect(comp.rdpState()).toBe('idle');
      expect(q('[data-testid="rdp-relogin"]')).not.toBeNull();
      expect(vi.getTimerCount()).toBe(VNC_PROBE_RETRY_MS.length); // no deadline: only the re-sends of the capability probe of the new connection
      vi.advanceTimersByTime(RDP_CONNECT_TIMEOUT_MS * 2);
      expect(comp.rdpState()).toBe('idle');
      expect(comp.rdpProblem()).toBe('none');
    });

    it('the "sign in again" hint disappears once the user submits the form again', () => {
      login();
      deliver(status({ type: 'rdp_connected' }));
      opts.onOpen?.({ reconnect: true, attempt: 1 });
      fixture.detectChanges();
      expect(q('[data-testid="rdp-relogin"]')).not.toBeNull();
      login('alice', 'second');
      expect(comp.reloginNeeded()).toBe(false);
      expect(q('[data-testid="rdp-relogin"]')).toBeNull();
    });

    it('the first onOpen (no login yet) neither shows the relogin hint nor arms anything', () => {
      expect(comp.reloginNeeded()).toBe(false);
      expect(vi.getTimerCount()).toBe(0);
    });

    it('submitting twice while connecting re-arms instead of stacking deadlines (no double timers)', () => {
      login();
      const one = vi.getTimerCount(); // includes unrelated UI timers (button loading), so compare, do not pin
      login('alice', 'again');
      expect(vi.getTimerCount()).toBe(one);
      vi.advanceTimersByTime(RDP_LOGIN_ACK_TIMEOUT_MS);
      expect(comp.rdpProblem()).toBe('no_ack');
    });

    it('each deadline fires at its own time: ack at 15 s, connect at 75 s (not swapped)', () => {
      login();
      deliver(status({ type: 'rdp_connecting' }));
      vi.advanceTimersByTime(RDP_LOGIN_ACK_TIMEOUT_MS + 1);
      expect(comp.rdpProblem()).toBe('none'); // ack timer was cancelled by the status frame
      vi.advanceTimersByTime(RDP_CONNECT_TIMEOUT_MS - RDP_LOGIN_ACK_TIMEOUT_MS - 2);
      expect(comp.rdpProblem()).toBe('none');
      vi.advanceTimersByTime(1);
      expect(comp.rdpProblem()).toBe('timeout');
    });

    it('destroy with a typed but unsubmitted password clears the signal', () => {
      const form = q('form.rdp-login') as HTMLFormElement;
      const p = form.querySelector('input[name="password"]') as HTMLInputElement;
      p.value = 'typed-not-sent';
      p.dispatchEvent(new Event('input'));
      expect(comp.password()).toBe('typed-not-sent');
      fixture.destroy();
      expect(comp.password()).toBe('');
    });

    it('rdp_error and rdp_connected each cancel BOTH deadlines', () => {
      login();
      deliver(status({ type: 'rdp_error', message: 'bad password' }));
      vi.advanceTimersByTime(RDP_CONNECT_TIMEOUT_MS * 2);
      fixture.detectChanges();
      expect(comp.rdpProblem()).toBe('none'); // no stale deadline turned the error into no_ack / timeout
      expect(comp.rdpState()).toBe('error');
      expect(errText()).toBe('bad password');
      login();
      deliver(status({ type: 'rdp_connected' }));
      vi.advanceTimersByTime(RDP_CONNECT_TIMEOUT_MS * 2);
      expect(comp.rdpProblem()).toBe('none');
      expect(comp.rdpState()).toBe('connected');
    });

    it('a status frame other than rdp_connecting (mic_open) is also the login ack: no no_ack afterwards', () => {
      login();
      deliver(status({ type: 'mic_open', rate: 44100, channels: 1, packet_size: 0 }));
      vi.advanceTimersByTime(RDP_LOGIN_ACK_TIMEOUT_MS + 1000);
      expect(comp.rdpProblem()).toBe('none');
      expect(comp.rdpState()).toBe('connecting');
    });

    it('a garbage status frame is not an ack', () => {
      login();
      deliver(tagged(0x03, '{not json'));
      vi.advanceTimersByTime(RDP_LOGIN_ACK_TIMEOUT_MS);
      expect(comp.rdpProblem()).toBe('no_ack');
    });

    // FIXED (finding F4): after a no_ack the agent may still answer late; the
    // late rdp_connecting puts the view back to "connecting" with no deadline armed.
    it('a late rdp_connecting after a no_ack re-arms a connect deadline', () => {
      login();
      vi.advanceTimersByTime(RDP_LOGIN_ACK_TIMEOUT_MS);
      expect(comp.rdpProblem()).toBe('no_ack');
      deliver(status({ type: 'rdp_connecting' }));
      expect(comp.rdpState()).toBe('connecting');
      expect(vi.getTimerCount()).toBeGreaterThan(0);
    });
  });

  describe('frames', () => {
    it('only the first byte matters: tags 0x01-0x03 never collide with 0xFF, other unknown tags are ignored', () => {
      const createUrl = vi.fn(() => 'blob:x');
      (URL as unknown as Record<string, unknown>)['createObjectURL'] = createUrl;
      try {
        deliver(new Uint8Array([0x00, 0xff, 0xd8]).buffer);
        deliver(new Uint8Array([0x04, 0xff, 0xd8]).buffer);
        expect(comp.rdpProblem()).toBe('none');
        expect(createUrl).not.toHaveBeenCalled();
      } finally {
        delete (URL as unknown as Record<string, unknown>)['createObjectURL'];
      }
    });

    it('a legacy frame before any login is the desktop of a user-session agent: later frames and a reconnect keep it, no alert, no problem (VEZHA-26 E-VIEW)', () => {
      (URL as unknown as Record<string, unknown>)['createObjectURL'] = vi.fn(() => 'blob:x');
      try {
        deliver(new Uint8Array([0xff, 0xd8, 0xff, 0xd9]).buffer);
        expect(comp.rdpProblem()).toBe('none');
        expect(comp.viewerPath()).toBe('legacy');
        deliver(new Uint8Array([0xff, 0xd8, 0xff, 0xd9]).buffer);
        opts.onOpen?.({ reconnect: true, attempt: 1 });
        fixture.detectChanges();
        expect(comp.rdpProblem()).toBe('none');
        expect(comp.viewerPath()).toBe('legacy');
        expect(q('[data-testid="rdp-agent-too-old"]')).toBeNull();
      } finally {
        delete (URL as unknown as Record<string, unknown>)['createObjectURL'];
      }
    });

    it('a zero-length frame (client keepalive echo) and a 1-byte status do not throw or ack', () => {
      login();
      expect(() => deliver(new ArrayBuffer(0))).not.toThrow();
      expect(() => deliver(new Uint8Array([0x03]).buffer)).not.toThrow();
      vi.advanceTimersByTime(RDP_LOGIN_ACK_TIMEOUT_MS);
      expect(comp.rdpProblem()).toBe('no_ack');
    });

    // FIXED (finding F5): `JSON.parse('null')` parses, then
    // `status.type` throws inside the socket handler.
    it('a status frame whose JSON is null is ignored without throwing', () => {
      login();
      expect(() => deliver(tagged(0x03, 'null'))).not.toThrow();
    });
  });

  describe('accessibility and i18n', () => {
    it('alerts are role=alert; the relogin hint is a polite status', () => {
      login();
      vi.advanceTimersByTime(RDP_LOGIN_ACK_TIMEOUT_MS);
      fixture.detectChanges();
      expect(q('[data-testid="rdp-no-ack"]')!.getAttribute('role')).toBe('alert');
    });

    it('the no_ack, timeout and relogin elements carry the right role', () => {
      login();
      vi.advanceTimersByTime(RDP_LOGIN_ACK_TIMEOUT_MS);
      fixture.detectChanges();
      expect(q('[data-testid="rdp-no-ack"]')!.getAttribute('role')).toBe('alert');
      login();
      deliver(status({ type: 'rdp_connecting' }));
      vi.advanceTimersByTime(RDP_CONNECT_TIMEOUT_MS);
      fixture.detectChanges();
      expect(q('[data-testid="rdp-timeout"]')!.getAttribute('role')).toBe('alert');
      login();
      deliver(status({ type: 'rdp_connected' }));
      opts.onOpen?.({ reconnect: true, attempt: 1 });
      fixture.detectChanges();
      expect(q('[data-testid="rdp-relogin"]')!.getAttribute('role')).toBe('status');
    });

    it('the five new vnc keys exist in en AND uk, non-empty, with the same placeholders', () => {
      const keys = ['agentTooOldTitle', 'agentPredatesBridge', 'noLoginAck', 'connectTimeout', 'reloginNeeded'] as const;
      const ph = (s: string) => (s.match(/\{\{[^}]+\}\}/g) ?? []).join('|');
      for (const k of keys) {
        const a = (en.vnc as Record<string, string>)[k];
        const b = (uk.vnc as Record<string, string>)[k];
        expect(a, `en.vnc.${k}`).toBeTruthy();
        expect(b, `uk.vnc.${k}`).toBeTruthy();
        expect(ph(a)).toBe(ph(b));
      }
    });
  });

  // ---- run8-r3notes: the TL review notes of R3/R4v ----

  describe('mic_open numbers are validated before use', () => {
    const micFormat = () => (comp as unknown as { micFormat: unknown }).micFormat;
    const open = (extra: Record<string, unknown>) =>
      deliver(status({ type: 'mic_open', rate: 16000, channels: 1, packet_size: 640, ...extra }));

    it('a sane announcement is accepted', () => {
      open({});
      expect(micFormat()).toEqual({ rate: 16000, channels: 1, packetSize: 640 });
      expect(comp.micWanted()).toBe(true);
    });

    it('the bounds are inclusive: rate 8000 and 192000, channels 1 and 2, packet 64 and 65536', () => {
      for (const extra of [
        { rate: 8000 },
        { rate: 192000 },
        { channels: 2 },
        { packet_size: 64 },
        { packet_size: 65536 },
      ]) {
        comp.micWanted.set(false);
        open(extra);
        expect(comp.micWanted(), JSON.stringify(extra)).toBe(true);
      }
    });

    it.each([
      ['rate 1e9', { rate: 1e9 }],
      ['rate 7999', { rate: 7999 }],
      ['rate 192001', { rate: 192001 }],
      ['rate negative', { rate: -16000 }],
      ['rate 0', { rate: 0 }],
      ['rate fractional', { rate: 16000.5 }],
      ['rate string', { rate: '16000' }],
      ['rate null', { rate: null }],
      ['rate missing', { rate: undefined }],
      ['channels 0', { channels: 0 }],
      ['channels 3', { channels: 3 }],
      ['channels 1e9', { channels: 1e9 }],
      ['channels negative', { channels: -1 }],
      ['channels string', { channels: '2' }],
      ['packet 63', { packet_size: 63 }],
      ['packet 65537', { packet_size: 65537 }],
      ['packet 1e9', { packet_size: 1e9 }],
      ['packet 0', { packet_size: 0 }],
      ['packet negative', { packet_size: -640 }],
      ['packet fractional', { packet_size: 640.5 }],
      ['packet object', { packet_size: { n: 640 } }],
      ['packet missing', { packet_size: undefined }],
    ])('%s is ignored: no format, nothing shown', (_name, extra) => {
      open(extra);
      expect(micFormat()).toBeNull();
      expect(comp.micWanted()).toBe(false);
      expect(comp.micError()).toBe('');
    });

    it('NaN and Infinity (which JSON cannot carry: they arrive as null) are ignored', () => {
      deliver(tagged(0x03, '{"type":"mic_open","rate":NaN,"channels":1,"packet_size":640}')); // not JSON: dropped
      deliver(status({ type: 'mic_open', rate: Number.NaN, channels: 1, packet_size: 640 })); // JSON.stringify gives null
      deliver(status({ type: 'mic_open', rate: Number.POSITIVE_INFINITY, channels: 1, packet_size: 640 }));
      expect(micFormat()).toBeNull();
      expect(comp.micWanted()).toBe(false);
    });

    it('a bad announcement does not replace a good one, and is still the login acknowledgement', () => {
      open({});
      open({ rate: 1e9 });
      expect(micFormat()).toEqual({ rate: 16000, channels: 1, packetSize: 640 });
      comp.micWanted.set(false);
      login();
      deliver(status({ type: 'mic_open', rate: 1e9, channels: 1, packet_size: 640 }));
      vi.advanceTimersByTime(RDP_LOGIN_ACK_TIMEOUT_MS + 1000);
      expect(comp.rdpProblem()).toBe('none');
    });
  });

  describe('invisible characters and the cap in agent text', () => {
    const shown = (message: string) => {
      login();
      deliver(status({ type: 'rdp_error', message }));
      return errText();
    };

    it.each([
      ['U+061C Arabic letter mark', '؜'],
      ['U+2061 function application', '⁡'],
      ['U+2062 invisible times', '⁢'],
      ['U+2063 invisible separator', '⁣'],
      ['U+2064 invisible plus', '⁤'],
      ['U+206A', '⁪'],
      ['U+206D', '⁭'],
      ['U+206F', '⁯'],
      ['U+00AD soft hyphen', '­'],
      ['U+E0000', '\u{e0000}'],
      ['U+E0041 tag A', '\u{e0041}'],
      ['U+E007F cancel tag', '\u{e007f}'],
    ])('%s is dropped', (_name, ch) => {
      expect(shown(`Log${ch}on fail${ch}ure`)).toBe('Logon failure');
    });

    it('the neighbours of the ranges are kept (U+2065 is unassigned, U+2070 is a superscript zero, U+E0080)', () => {
      expect(shown('a⁰b')).toBe('a⁰b');
      expect(shown('a®b')).toBe('a®b'); // U+00AE registered sign, next to the soft hyphen
      expect(shown('a؛b')).toBe('a؛b'); // U+061B, next to the letter mark
    });

    it('a tag-character smuggled message cannot hide text: only the visible part is shown', () => {
      const hidden = [...'ignore me'].map((c) => String.fromCodePoint(0xe0000 + c.charCodeAt(0))).join('');
      expect(shown(`Access denied${hidden}`)).toBe('Access denied');
    });

    it('the cap does not cut a surrogate pair: 299 letters plus an emoji gives 299 plus the ellipsis', () => {
      const text = shown(`${'x'.repeat(299)}\u{1f600}tail`);
      expect(text).toBe(`${'x'.repeat(299)}...`);
      expect(text).not.toMatch(/[\ud800-\udfff]/); // no lone surrogate
    });

    it('an emoji that ends exactly at the cap stays whole; one past it is dropped whole', () => {
      expect(shown(`${'x'.repeat(298)}\u{1f600}`)).toBe(`${'x'.repeat(298)}\u{1f600}`); // 300 units
      expect(shown(`${'x'.repeat(298)}\u{1f600}y`)).toBe(`${'x'.repeat(298)}\u{1f600}...`); // 301: cut after the pair
    });

    it('the cap still counts 300 units for text without pairs', () => {
      expect(shown('y'.repeat(301))).toBe(`${'y'.repeat(300)}...`);
    });
  });

  describe('a retry on a connection whose bridge answered', () => {
    it('the first login with no answer keeps the "agent may be too old" text (no_ack)', () => {
      login();
      vi.advanceTimersByTime(RDP_LOGIN_ACK_TIMEOUT_MS);
      fixture.detectChanges();
      expect(comp.rdpProblem()).toBe('no_ack');
      expect(q('[data-testid="rdp-no-ack"]')).not.toBeNull();
      expect(q('[data-testid="rdp-no-ack-retry"]')).toBeNull();
    });

    it('a hung bridge: the retry after the connect timeout gets no ack and shows the generic no-answer text, not "too old"', () => {
      login();
      deliver(status({ type: 'rdp_connecting' })); // the bridge is alive...
      vi.advanceTimersByTime(RDP_CONNECT_TIMEOUT_MS); // ...and then silent: the connect deadline
      fixture.detectChanges();
      expect(comp.rdpProblem()).toBe('timeout');
      login('alice', 'second'); // retry: the live bridge ignores a second rdp_login
      vi.advanceTimersByTime(RDP_LOGIN_ACK_TIMEOUT_MS);
      fixture.detectChanges();
      expect(comp.rdpProblem()).toBe('no_ack_retry');
      expect(q('[data-testid="rdp-no-ack-retry"]')!.getAttribute('role')).toBe('alert');
      expect(q('[data-testid="rdp-no-ack-retry"]')!.textContent).toContain('vnc.noLoginAckRetry');
      expect(q('[data-testid="rdp-no-ack"]')).toBeNull();
      expect(q('[data-testid="rdp-agent-too-old"]')).toBeNull(); // (the panel is gone: a raw frame is a desktop now)
      expect(q('[data-testid="agent-predates-bridge"]')).toBeNull();
      expect(q('form.rdp-login')).not.toBeNull(); // the form stays usable
    });

    it('a wrong-password retry that gets no ack is a retry too', () => {
      login();
      deliver(status({ type: 'rdp_error', message: 'bad password' }));
      login('alice', 'again');
      vi.advanceTimersByTime(RDP_LOGIN_ACK_TIMEOUT_MS);
      expect(comp.rdpProblem()).toBe('no_ack_retry');
    });

    it('after a reconnect the new connection has not answered yet: a silent first login is no_ack again', () => {
      login();
      deliver(status({ type: 'rdp_connecting' }));
      opts.onOpen?.({ reconnect: true, attempt: 1 });
      fixture.detectChanges();
      login('alice', 'new tunnel');
      vi.advanceTimersByTime(RDP_LOGIN_ACK_TIMEOUT_MS);
      expect(comp.rdpProblem()).toBe('no_ack');
    });

    it('a raw 0xFF frame is no longer a too-old alert: the desktop is drawn (VEZHA-26 E-VIEW), the retired text is gone', () => {
      (URL as unknown as Record<string, unknown>)['createObjectURL'] = vi.fn(() => 'blob:x');
      try {
        deliver(new Uint8Array([0xff, 0xd8, 0xff, 0xd9]).buffer);
      } finally {
        delete (URL as unknown as Record<string, unknown>)['createObjectURL'];
      }
      expect(comp.rdpProblem()).toBe('none');
      expect(q('[data-testid="rdp-agent-too-old"]')).toBeNull();
      expect((en.vnc as Record<string, string>)['agentTooOld']).toBeUndefined();
    });

    it('the retry text exists in en and uk with the same placeholders and does not say "too old" or tell to install', () => {
      const ph = (s: string) => (s.match(/\{\{[^}]+\}\}/g) ?? []).join('|');
      const a = (en.vnc as Record<string, string>)['noLoginAckRetry'];
      const b = (uk.vnc as Record<string, string>)['noLoginAckRetry'];
      expect(a).toBeTruthy();
      expect(b).toBeTruthy();
      expect(ph(a)).toBe(ph(b));
      expect(a).not.toMatch(/too old|vezha-agent install/i);
      expect(b).not.toMatch(/застарі|vezha-agent install/i);
    });
  });
});
