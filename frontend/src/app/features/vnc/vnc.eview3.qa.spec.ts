import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { TranslateModule } from '@ngx-translate/core';
import { of } from 'rxjs';
import {
  VncComponent,
  BACK_RESUME_WAIT_MS,
  DESKTOP_STALL_RECONNECT_MS,
} from './vnc.component';
import { ServerService } from '../../core/api/server.service';
import { WebSocketService, ReconnectingOptions } from '../../core/services/websocket.service';

/**
 * VEZHA-26 E-VIEW-3 QA: probes of the "Back to the screen" wait (`BACK_RESUME_WAIT_MS`) that
 * `vnc.eview3.spec.ts` does not make: a clock that steps back or forward, a double click, the form
 * opened again, a connection that comes back inside the wait, frame and timer in the same instant.
 * Time is the fake clock of vitest. Same harness as `vnc.eview3.spec.ts`.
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

describe('VncComponent: QA probes of the Back wait (VEZHA-26 E-VIEW-3)', () => {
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

  // ───────────────────────── QA probes of the Back wait ─────────────────────────

  it('QA F-QA-8 (fixed in E-VIEW-4, monotonic clock): a clock that steps BACK between the end of the sign-in and the click does not stretch the wait', async () => {
    await userSessionAgent();
    failedSignIn();
    advance(100);
    vi.setSystemTime(Date.now() - 60 * 60 * 1000); // an NTP step, a manual change: an hour back
    comp.closeLogin();
    advance(BACK_RESUME_WAIT_MS);
    // the contract: the new session is asked for within BACK_RESUME_WAIT_MS of the click at the latest
    expect(reconnectNow).toHaveBeenCalledTimes(1);
  });

  // E-VIEW-4 (701.1): this spec used to say that a wall clock that steps FORWARD makes the click ask at
  // once (the wait was counted with `Date.now()`). The wait is counted with a monotonic reading now
  // (F-QA-8), which a wall-clock step does not touch: the wait runs its course, in either direction,
  // and asks once at its end. The step itself is the same; the expectation changed on purpose.
  it('a wall clock that steps FORWARD changes nothing: the wait runs to its end and asks once', async () => {
    await userSessionAgent();
    failedSignIn();
    advance(100);
    vi.setSystemTime(Date.now() + 60 * 60 * 1000);
    comp.closeLogin();
    expect(reconnectNow).not.toHaveBeenCalled();
    advance(BACK_RESUME_WAIT_MS - 100 - 1);
    expect(reconnectNow).not.toHaveBeenCalled();
    advance(1);
    expect(reconnectNow).toHaveBeenCalledTimes(1);
    advance(BACK_RESUME_WAIT_MS * 5);
    expect(reconnectNow).toHaveBeenCalledTimes(1);
  });

  it('a double click on Back during the wait asks for one new session, at the end of the wait', async () => {
    await userSessionAgent();
    failedSignIn();
    advance(50);
    comp.closeLogin();
    advance(50);
    comp.closeLogin(); // the form is closed already and the state is idle: nothing changes
    advance(BACK_RESUME_WAIT_MS - 100 - 1);
    expect(reconnectNow).not.toHaveBeenCalled();
    advance(1);
    expect(reconnectNow).toHaveBeenCalledTimes(1);
    advance(BACK_RESUME_WAIT_MS * 3);
    expect(reconnectNow).toHaveBeenCalledTimes(1);
  });

  it('QA F-QA-9 (fixed in E-VIEW-4): Back, the form opened again inside the wait, Back again: an agent that never resumes its stream still gets the new session', async () => {
    await userSessionAgent();
    failedSignIn();
    comp.closeLogin(); // the wait starts
    comp.openLogin(); // the user changes their mind: the wait is over (the form is open)
    fixture.detectChanges();
    advance(BACK_RESUME_WAIT_MS * 2);
    expect(reconnectNow, 'the wait did not pull the form away').not.toHaveBeenCalled();
    comp.closeLogin(); // the state is idle, not an error: no new Back wait is started
    fixture.detectChanges();
    // no raw frame ever comes (an agent from before E-VIEW-2) and no watch is armed without a frame:
    // nothing asks for the new session. The contract of closeLogin says one is asked for.
    advance(DESKTOP_STALL_RECONNECT_MS * 4);
    expect(reconnectNow).toHaveBeenCalledTimes(1);
  });

  it('Back after the connection was re-established: nothing is asked for (a new tunnel session has no sign-in behind it)', async () => {
    await userSessionAgent();
    failedSignIn();
    advance(500);
    reopen(); // the socket dropped and came back: a new agent-side session
    comp.closeLogin();
    advance(BACK_RESUME_WAIT_MS * 3);
    expect(reconnectNow).not.toHaveBeenCalled();
  });

  it('Back while the socket is down and comes back inside the wait: the late timer asks for nothing', async () => {
    await userSessionAgent();
    failedSignIn();
    comp.closeLogin();
    advance(BACK_RESUME_WAIT_MS / 2);
    reopen();
    advance(BACK_RESUME_WAIT_MS * 2);
    expect(reconnectNow).not.toHaveBeenCalled();
  });

  it('three failures and three Backs, each answered by a frame in time: never a new session', async () => {
    await userSessionAgent();
    for (let i = 0; i < 3; i++) {
      failedSignIn();
      advance(300);
      comp.closeLogin();
      advance(300);
      paintRaw(); // the restarted loop
      advance(BACK_RESUME_WAIT_MS * 2);
    }
    expect(reconnectNow).not.toHaveBeenCalled();
  });

  it('a frame that arrives in the very millisecond the wait ends keeps the session (frame first), and the other order asks once', async () => {
    await userSessionAgent();
    failedSignIn();
    comp.closeLogin();
    advance(BACK_RESUME_WAIT_MS - 1);
    paintRaw();
    advance(10);
    expect(reconnectNow).not.toHaveBeenCalled();

    failedSignIn();
    comp.closeLogin();
    advance(BACK_RESUME_WAIT_MS);
    paintRaw(); // too late: the timer ran first
    advance(BACK_RESUME_WAIT_MS * 2);
    expect(reconnectNow).toHaveBeenCalledTimes(1);
  });
});
