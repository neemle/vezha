import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { TranslateModule } from '@ngx-translate/core';
import { of } from 'rxjs';
import { VncComponent, BACK_RESUME_WAIT_MS } from './vnc.component';
import { ServerService } from '../../core/api/server.service';
import { WebSocketService, ReconnectingOptions } from '../../core/services/websocket.service';

/**
 * VEZHA-26 E-VIEW-4 QA: the monotonic Back wait (F-QA-8) and the remembered cancelled wait (F-QA-9)
 * attacked beyond the dev's specs: Back/form/Back chains, a frame while the form is open, a second
 * end of the bridge inside the wait, wall-clock jumps both ways across a chain, the form opened in
 * the tick before the timer, a destroyed view, a new sign-in after the remembered wait.
 * Time is the fake clock of vitest. Same harness as `vnc.eview3.qa.spec.ts`.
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

describe('VncComponent: QA of the E-VIEW-4 Back wait (monotonic clock, remembered cancelled wait)', () => {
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
  const advance = (ms: number) => {
    vi.advanceTimersByTime(ms);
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

  // ───────────────────────── attacks on F-QA-8 and F-QA-9 ─────────────────────────

  it('Back, the form, Back, the form, Back: ONE new session in all, at the end of the wait counted from the end of the sign-in', async () => {
    await userSessionAgent();
    failedSignIn(); // T0
    advance(100);
    comp.closeLogin(); // T0+100: the wait starts
    advance(200);
    comp.openLogin(); // T0+300: it ends (the form is open)
    advance(200);
    comp.closeLogin(); // T0+500: owed again, 1500 ms left
    advance(200);
    comp.openLogin(); // T0+700
    advance(200);
    comp.closeLogin(); // T0+900: 1100 ms left
    advance(BACK_RESUME_WAIT_MS - 900 - 1);
    expect(reconnectNow).not.toHaveBeenCalled();
    advance(1); // T0+2000
    expect(reconnectNow).toHaveBeenCalledTimes(1);
    advance(BACK_RESUME_WAIT_MS * 5);
    expect(reconnectNow).toHaveBeenCalledTimes(1);
  });

  it('Back, the form, a frame comes while the form is open, Back: no new session, now or after any later Back', async () => {
    await userSessionAgent();
    failedSignIn();
    comp.closeLogin();
    comp.openLogin();
    advance(300);
    paintRaw(); // the restarted loop answers while the form is open
    comp.closeLogin();
    advance(BACK_RESUME_WAIT_MS * 3);
    expect(reconnectNow).not.toHaveBeenCalled();
    comp.openLogin();
    comp.closeLogin(); // the picture is live: nothing is owed
    advance(BACK_RESUME_WAIT_MS * 3);
    expect(reconnectNow).not.toHaveBeenCalled();
  });

  it('the bridge ends AGAIN while the wait is pending (a late second rdp_error): the clock restarts from that end, the old timer asks for nothing', async () => {
    await userSessionAgent();
    failedSignIn(); // T0
    advance(100);
    comp.closeLogin(); // timer for T0+2000
    advance(300);
    deliver(status({ type: 'rdp_error', code: 'auth', message: 'second end' })); // T0+400: a new end
    advance(50);
    comp.closeLogin(); // T0+450: owed from T0+400
    advance(BACK_RESUME_WAIT_MS - 450); // T0+2000: the OLD timer's time
    expect(reconnectNow, 'the old wait fired').not.toHaveBeenCalled();
    advance(400 - 1); // T0+2399
    expect(reconnectNow).not.toHaveBeenCalled();
    advance(1); // T0+2400
    expect(reconnectNow).toHaveBeenCalledTimes(1);
    advance(BACK_RESUME_WAIT_MS * 3);
    expect(reconnectNow).toHaveBeenCalledTimes(1);
  });

  it('the wall clock jumps an hour BACK and an hour FORWARD across Back, the form, Back: the wait is not touched', async () => {
    await userSessionAgent();
    failedSignIn(); // T0
    advance(100);
    vi.setSystemTime(Date.now() - 60 * 60 * 1000);
    comp.closeLogin(); // T0+100, 1900 left
    advance(300);
    vi.setSystemTime(Date.now() + 2 * 60 * 60 * 1000);
    comp.openLogin(); // T0+400
    advance(300);
    vi.setSystemTime(Date.now() - 3 * 60 * 60 * 1000);
    comp.closeLogin(); // T0+700, 1300 left
    advance(BACK_RESUME_WAIT_MS - 700 - 1);
    expect(reconnectNow).not.toHaveBeenCalled();
    advance(1);
    expect(reconnectNow).toHaveBeenCalledTimes(1);
  });

  it('the form is opened in the very tick before the wait would fire: the wait is over, nothing is pulled away; the Back that follows asks at once, once', async () => {
    await userSessionAgent();
    failedSignIn();
    comp.closeLogin(); // 2000 ms
    advance(BACK_RESUME_WAIT_MS - 1);
    comp.openLogin(); // 1 ms before the timer
    advance(10);
    expect(reconnectNow).not.toHaveBeenCalled();
    expect(q('form.rdp-login'), 'the form is still open').not.toBeNull();
    comp.closeLogin(); // more than the wait since the end: at once
    expect(reconnectNow).toHaveBeenCalledTimes(1);
    advance(BACK_RESUME_WAIT_MS * 3);
    expect(reconnectNow).toHaveBeenCalledTimes(1);
  });

  it('once the remembered wait has been used up, a later form and Back with no sign-in in between ask for nothing more', async () => {
    await userSessionAgent();
    failedSignIn();
    comp.closeLogin();
    comp.openLogin();
    comp.closeLogin(); // the remembered wait is owed and runs
    advance(BACK_RESUME_WAIT_MS);
    expect(reconnectNow).toHaveBeenCalledTimes(1);
    comp.openLogin();
    comp.closeLogin(); // no new failure: nothing is owed
    advance(BACK_RESUME_WAIT_MS * 3);
    expect(reconnectNow).toHaveBeenCalledTimes(1);
  });

  it('a destroyed view with the remembered wait pending asks for nothing', async () => {
    await userSessionAgent();
    failedSignIn();
    comp.closeLogin();
    comp.openLogin();
    comp.closeLogin(); // a wait is pending
    fixture.destroy();
    advance(BACK_RESUME_WAIT_MS * 3);
    expect(reconnectNow).not.toHaveBeenCalled();
  });

  it('the remembered wait does not survive a NEW sign-in: its failure is judged by its own end', async () => {
    await userSessionAgent();
    failedSignIn(); // T0
    comp.closeLogin();
    comp.openLogin(); // remembered
    advance(500);
    signIn(); // a new login from the same form
    deliver(status({ type: 'rdp_connecting' }));
    advance(200);
    deliver(status({ type: 'rdp_error', code: 'auth', message: 'logon failure' })); // T0+700: a new end
    comp.closeLogin(); // owed from T0+700
    advance(BACK_RESUME_WAIT_MS - 1);
    expect(reconnectNow).not.toHaveBeenCalled();
    advance(1);
    expect(reconnectNow).toHaveBeenCalledTimes(1);
  });

  it('Back during a login under way (connecting) does nothing and does not use up the remembered wait', async () => {
    await userSessionAgent();
    failedSignIn();
    comp.closeLogin();
    comp.openLogin(); // remembered
    signIn();
    deliver(status({ type: 'rdp_connecting' }));
    comp.closeLogin(); // refused while connecting
    advance(BACK_RESUME_WAIT_MS * 3);
    expect(reconnectNow, 'no ask while a login is under way').not.toHaveBeenCalled();
    deliver(status({ type: 'rdp_error', code: 'auth', message: 'logon failure' }));
    comp.closeLogin();
    advance(BACK_RESUME_WAIT_MS);
    expect(reconnectNow).toHaveBeenCalledTimes(1);
  });
});
