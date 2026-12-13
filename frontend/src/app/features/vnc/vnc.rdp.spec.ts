import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { TranslateModule } from '@ngx-translate/core';
import { of } from 'rxjs';
import {
  VncComponent,
  VNC_CLIENT_KEEPALIVE_MS,
  RDP_LOGIN_ACK_TIMEOUT_MS,
  VNC_PROBE_RETRY_MS,
  RDP_CONNECT_TIMEOUT_MS,
} from './vnc.component';
import { ServerService } from '../../core/api/server.service';
import { WebSocketService, ReconnectingOptions } from '../../core/services/websocket.service';
import { RESTART_BANNER_MS } from '../../core/services/terminal-session';

/**
 * VEZHA-26 R4v: the Windows (RDP bridge) viewer is hardened against a legacy agent
 * (raw 0xFF JPEG frames, `rdp_login` ignored), shows agent errors as text only and
 * never keeps the Windows password past the login frame.
 */
describe('VncComponent Windows RDP viewer (VEZHA-26 R4v)', () => {
  let fixture: ComponentFixture<VncComponent>;
  let comp: VncComponent;
  let opts: ReconnectingOptions;
  let connect: ReturnType<typeof vi.fn>;
  let send: ReturnType<typeof vi.fn>;

  const PASSWORD = 'S3cr3t-Pa$$w0rd-planted';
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
  const deliver = (data: ArrayBuffer) => {
    opts.onMessage?.({ data } as MessageEvent);
    fixture.detectChanges();
  };
  const legacyJpeg = () => new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0xff, 0xd9]).buffer;

  const sentMessages = (): Record<string, unknown>[] =>
    send.mock.calls
      .map((c) => c[0] as Uint8Array)
      .filter((b) => b.length > 0 && b[0] === 0x7b)
      .map((b) => JSON.parse(new TextDecoder().decode(b)) as Record<string, unknown>);

  /** Type credentials into the real form and submit it, as a user would. */
  const login = (user = 'alice', pass = PASSWORD) => {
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

  beforeEach(async () => {
    send = vi.fn().mockReturnValue(true);
    connect = vi.fn((_path: string, o: ReconnectingOptions) => {
      opts = o;
      return {
        socket: () => null,
        send,
        isConnected: () => true,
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
          useValue: {
            getById: vi.fn().mockReturnValue(of({ id: 's', name: 'S', hostname: 'h', os: 'Windows 11 Pro' })),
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
    opts.onOpen?.({ reconnect: false, attempt: 0 });
    fixture.detectChanges();
    vi.useFakeTimers();
  }, 60_000); // the first TestBed compile of the file is slow on a loaded host

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    delete (URL as unknown as Record<string, unknown>)['createObjectURL'];
  });

  describe('legacy agent (G4)', () => {
    it('raw 0xFF JPEG frames from a Windows server are the desktop of the agent of a user session: drawn, not "too old" (VEZHA-26 E-VIEW; R4v used to tell the user to update the agent)', () => {
      const createUrl = vi.fn(() => 'blob:x');
      (URL as unknown as Record<string, unknown>)['createObjectURL'] = createUrl;
      deliver(legacyJpeg());
      expect(comp.rdpProblem()).toBe('none');
      expect(comp.viewerPath()).toBe('legacy');
      expect(q('[data-testid="rdp-agent-too-old"]')).toBeNull();
      expect(q('[data-testid="agent-predates-bridge"]')).toBeNull(); // no version: nothing is claimed
      expect(q('form.rdp-login')).toBeNull(); // the picture is what there is to see; the sign-in is one click away
      expect(q('[data-testid="vnc-open-login"]')).not.toBeNull();
      expect(createUrl).toHaveBeenCalled(); // drawn
    });

    it('a legacy agent that never answers the login: no_ack after the bounded timeout, then the form returns', () => {
      login();
      expect(comp.rdpState()).toBe('connecting');
      vi.advanceTimersByTime(RDP_LOGIN_ACK_TIMEOUT_MS - 1);
      fixture.detectChanges();
      expect(comp.rdpProblem()).toBe('none');
      expect(q('[data-testid="rdp-no-ack"]')).toBeNull();

      vi.advanceTimersByTime(1);
      fixture.detectChanges();
      expect(comp.rdpProblem()).toBe('no_ack');
      expect(comp.rdpState()).toBe('error');
      const msg = q('[data-testid="rdp-no-ack"]');
      expect(msg).not.toBeNull();
      expect(msg!.textContent).toContain('vnc.noLoginAck');
      expect(q('form.rdp-login')).not.toBeNull(); // the user can retry after updating
      expect(vi.getTimerCount()).toBe(0); // the connect deadline is cancelled too
    });

    it('a legacy frame after the login ends the wait at once (before the ack timeout): the agent streams its desktop and ignored the login (VEZHA-26 E-VIEW)', () => {
      (URL as unknown as Record<string, unknown>)['createObjectURL'] = vi.fn(() => 'blob:x');
      login();
      deliver(legacyJpeg());
      expect(comp.rdpProblem()).toBe('no_ack');
      expect(comp.rdpState()).toBe('error');
      expect(comp.viewerPath()).toBe('legacy');
      expect(vi.getTimerCount()).toBe(0);
    });

    it('a legacy frame never disturbs an established bridge session', () => {
      login();
      deliver(status({ type: 'rdp_connected' }));
      deliver(legacyJpeg());
      expect(comp.rdpState()).toBe('connected');
      expect(comp.rdpProblem()).toBe('none');
    });

    it('retrying after a no_ack clears the message and arms the timeout again', () => {
      login();
      vi.advanceTimersByTime(RDP_LOGIN_ACK_TIMEOUT_MS);
      fixture.detectChanges();
      expect(comp.rdpProblem()).toBe('no_ack');
      login('alice', 'again');
      expect(comp.rdpProblem()).toBe('none');
      expect(comp.rdpState()).toBe('connecting');
      vi.advanceTimersByTime(RDP_LOGIN_ACK_TIMEOUT_MS);
      expect(comp.rdpProblem()).toBe('no_ack');
    });
  });

  describe('login handshake', () => {
    it('sends rdp_login with the credentials and the requested size', () => {
      login('alice');
      const m = sentMessages().find((x) => x['type'] === 'rdp_login')!;
      expect(m).toBeDefined();
      expect(m['username']).toBe('alice');
      expect(m['password']).toBe(PASSWORD);
      expect(m['width']).toBeGreaterThanOrEqual(640);
      expect(m['height']).toBeGreaterThanOrEqual(480);
    });

    it('the ack (rdp_connecting) cancels the ack timeout; rdp_connected cancels every deadline', () => {
      login();
      deliver(status({ type: 'rdp_connecting' }));
      vi.advanceTimersByTime(RDP_LOGIN_ACK_TIMEOUT_MS + 1000);
      expect(comp.rdpProblem()).toBe('none');
      expect(comp.rdpState()).toBe('connecting');

      deliver(status({ type: 'rdp_connected' }));
      expect(comp.rdpState()).toBe('connected');
      vi.advanceTimersByTime(RDP_CONNECT_TIMEOUT_MS * 2);
      expect(comp.rdpProblem()).toBe('none');
      expect(comp.rdpState()).toBe('connected');
    });

    it('acknowledged but no desktop in time: distinct "timeout" problem, not "agent too old"', () => {
      login();
      deliver(status({ type: 'rdp_connecting' }));
      vi.advanceTimersByTime(RDP_CONNECT_TIMEOUT_MS);
      fixture.detectChanges();
      expect(comp.rdpProblem()).toBe('timeout');
      expect(q('[data-testid="rdp-timeout"]')!.textContent).toContain('vnc.connectTimeout');
      expect(q('[data-testid="rdp-no-ack"]')).toBeNull();
      expect(q('[data-testid="rdp-agent-too-old"]')).toBeNull();
    });

    it('a late desktop after a timeout still wins', () => {
      login();
      vi.advanceTimersByTime(RDP_LOGIN_ACK_TIMEOUT_MS);
      deliver(status({ type: 'rdp_connected' }));
      expect(comp.rdpState()).toBe('connected');
      expect(comp.rdpProblem()).toBe('none');
    });

    it('the ack timeout is shorter than the connect timeout, which is above the agent own 30 s', () => {
      expect(RDP_LOGIN_ACK_TIMEOUT_MS).toBeLessThan(RDP_CONNECT_TIMEOUT_MS);
      // 20 s host guard + 30 s agent connect timeout = 50 s, so the agent error wins; 75 s with margin
      expect(RDP_CONNECT_TIMEOUT_MS).toBeGreaterThanOrEqual(50_000);
      expect(RDP_CONNECT_TIMEOUT_MS).toBe(75_000);
    });

    it('destroying the viewer clears the login deadlines', () => {
      login();
      fixture.destroy();
      vi.advanceTimersByTime(RDP_CONNECT_TIMEOUT_MS * 2);
      expect(comp.rdpProblem()).toBe('none'); // no deadline fired on the dead viewer
      expect(comp.rdpState()).toBe('connecting');
    });
  });

  describe('agent errors are shown as text (b)', () => {
    const hostile = `<img src=x onerror="alert(1)"><script>alert('x')</script> "quoted" & 'single'`;

    it('hostile message and code render as literal text, never as markup', () => {
      login();
      deliver(status({ type: 'rdp_error', code: '<b>E_AUTH</b>', message: hostile }));
      const box = q('[data-testid="rdp-error"]')!;
      expect(box).not.toBeNull();
      expect(box.textContent).toBe(`[<b>E_AUTH</b>] ${hostile}`);
      expect(box.children.length).toBe(0); // no element was created from the text
      expect(box.querySelector('img,script,b')).toBeNull();
      expect(el().querySelector('img[src="x"], script')).toBeNull();
      expect(box.innerHTML).toContain('&lt;img');
      expect(box.innerHTML).not.toContain('<img');
      expect(box.getAttribute('role')).toBe('alert');
    });

    it('the message alone, and the generic fallback for a missing or non-string message', () => {
      login();
      deliver(status({ type: 'rdp_error', message: 'Logon failure: unknown user name or bad password' }));
      expect(q('[data-testid="rdp-error"]')!.textContent).toBe('Logon failure: unknown user name or bad password');

      deliver(status({ type: 'rdp_error', message: { toString: 'x' } }));
      expect(q('[data-testid="rdp-error"]')!.textContent).toBe('Remote Desktop connection failed');
      deliver(status({ type: 'rdp_error' }));
      expect(q('[data-testid="rdp-error"]')!.textContent).toBe('Remote Desktop connection failed');
    });

    it('control characters are dropped and an oversized message is bounded', () => {
      login();
      deliver(status({ type: 'rdp_error', message: `line1\n\u0000\u001b[31mred\r\nline2` }));
      const text = q('[data-testid="rdp-error"]')!.textContent!;
      expect(text).not.toMatch(/[\u0000-\u001f]/);
      expect(text).toContain('line1');
      expect(text).toContain('line2');

      deliver(status({ type: 'rdp_error', message: 'x'.repeat(5000) }));
      expect(q('[data-testid="rdp-error"]')!.textContent!.length).toBeLessThanOrEqual(310);
    });

    it('an error asks again: the form stays, the login is not re-sent and no deadline is left', () => {
      login();
      const before = sentMessages().filter((m) => m['type'] === 'rdp_login').length;
      deliver(status({ type: 'rdp_error', message: 'Logon failure' }));
      expect(comp.rdpState()).toBe('error');
      expect(q('form.rdp-login')).not.toBeNull();
      opts.onOpen?.({ reconnect: true, attempt: 1 });
      expect(sentMessages().filter((m) => m['type'] === 'rdp_login').length).toBe(before);
      expect(vi.getTimerCount()).toBe(VNC_PROBE_RETRY_MS.length); // no deadline: only the re-sends of the capability probe of the new connection
    });
  });

  describe('the password is not kept (d)', () => {
    const everything = (): string => {
      // every own field of the component: signals are read, plain fields serialised
      const seen: string[] = [];
      for (const key of Object.getOwnPropertyNames(comp)) {
        const v = (comp as unknown as Record<string, unknown>)[key];
        try {
          const val = typeof v === 'function' ? (v as () => unknown)() : v;
          seen.push(`${key}=${JSON.stringify(val) ?? String(val)}`);
        } catch {
          seen.push(`${key}=<unreadable>`);
        }
      }
      return seen.join('\n');
    };

    it('the field, the signal and the component state hold no password once the frame is sent', () => {
      login();
      expect(sentMessages().some((m) => m['password'] === PASSWORD)).toBe(true); // it was sent...
      expect(comp.password()).toBe('');
      const input = q('input[name="password"]') as HTMLInputElement | null;
      expect(input === null || input.value === '').toBe(true);
      expect(everything()).not.toContain(PASSWORD); // ...and is nowhere in the state
      expect(comp.username()).toBe('alice'); // the user name stays for the retry
    });

    it('while typing, the password is held only by the password signal', () => {
      const form = q('form.rdp-login') as HTMLFormElement;
      const p = form.querySelector('input[name="password"]') as HTMLInputElement;
      p.value = PASSWORD;
      p.dispatchEvent(new Event('input'));
      expect(comp.password()).toBe(PASSWORD);
      expect(comp.rdpError()).not.toContain(PASSWORD);
    });

    it('is absent after every outcome and after teardown', () => {
      login();
      deliver(status({ type: 'rdp_connected' }));
      expect(everything()).not.toContain(PASSWORD);
      deliver(status({ type: 'rdp_error', message: 'x' }));
      expect(everything()).not.toContain(PASSWORD);
      fixture.destroy();
      expect(comp.password()).toBe('');
    });

    it('a reconnect does NOT re-send the password: the form returns with the user name', () => {
      login();
      deliver(status({ type: 'rdp_connected' }));
      const logins = () => sentMessages().filter((m) => m['type'] === 'rdp_login');
      expect(logins().length).toBe(1);

      opts.onOpen?.({ reconnect: true, attempt: 1 });
      opts.onReconnected?.({ attempt: 1 });
      fixture.detectChanges();
      expect(logins().length).toBe(1); // nothing was re-sent
      expect(comp.rdpState()).toBe('idle');
      expect(q('[data-testid="rdp-relogin"]')).not.toBeNull();
      expect((q('input[name="username"]') as HTMLInputElement).value).toBe('alice');
      expect((q('input[name="password"]') as HTMLInputElement).value).toBe('');
    });

    it('nothing is logged to the console and nothing is written to browser storage', () => {
      const spies = (['log', 'info', 'warn', 'error', 'debug'] as const).map((m) => vi.spyOn(console, m));
      const setItem = vi.spyOn(Storage.prototype, 'setItem');
      login();
      deliver(status({ type: 'rdp_connecting' }));
      deliver(status({ type: 'rdp_error', message: 'Logon failure' }));
      opts.onOpen?.({ reconnect: true, attempt: 1 });
      const logged = spies
        .flatMap((s) => s.mock.calls)
        .map((c) => c.map((a) => String(a)).join(' '))
        .join('\n');
      expect(logged).not.toContain(PASSWORD);
      expect(setItem.mock.calls.some((c) => String(c[1]).includes(PASSWORD))).toBe(false);
      expect(JSON.stringify(Object.entries(localStorage))).not.toContain(PASSWORD);
      expect(JSON.stringify(Object.entries(sessionStorage))).not.toContain(PASSWORD);
      expect(document.cookie).not.toContain(PASSWORD);
    });
  });

  describe('keepalive and reconnect banner are unchanged (c)', () => {
    it('keeps the empty-frame keepalive and the generous stale threshold for Windows', () => {
      expect(opts.clientKeepaliveMs).toBe(VNC_CLIENT_KEEPALIVE_MS);
      expect(opts.staleThresholdMs).toBe(120_000);
    });

    it('a reconnect still shows one status banner, then hides it', () => {
      opts.onReconnected?.({ attempt: 1 });
      fixture.detectChanges();
      const banners = () => el().querySelectorAll('.restart-banner[role="status"]');
      expect(banners().length).toBe(1);
      vi.advanceTimersByTime(RESTART_BANNER_MS);
      fixture.detectChanges();
      expect(banners().length).toBe(0);
    });

    it('JPEG frames of a bridge session (tag 0x01) still take the normal path', () => {
      login();
      deliver(status({ type: 'rdp_connected' }));
      const createUrl = vi.fn(() => 'blob:x');
      (URL as unknown as Record<string, unknown>)['createObjectURL'] = createUrl;
      deliver(tagged(0x01, new Uint8Array([0xff, 0xd8, 0xff, 0xd9])));
      expect(createUrl).toHaveBeenCalledTimes(1);
      expect(comp.rdpProblem()).toBe('none');
    });
  });
});
