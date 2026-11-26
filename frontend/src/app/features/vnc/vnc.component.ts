import {
  Component,
  computed,
  inject,
  signal,
  OnInit,
  OnDestroy,
  input,
  ElementRef,
  AfterViewInit,
  viewChild,
} from '@angular/core';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzInputModule } from 'ng-zorro-antd/input';
import { HttpErrorResponse } from '@angular/common/http';
import { TranslateModule } from '@ngx-translate/core';
import { LoadingSpinnerComponent } from '../../shared/components';
import { ServerService } from '../../core/api/server.service';
import { serverAccessProbeUrl } from '../../core/services/access-probe';
import { WebSocketService, ReconnectingConnection } from '../../core/services/websocket.service';
import { RestartBanner } from '../../core/services/terminal-session';
import { Server } from '../../core/models/server.model';

/**
 * Remote desktop viewer.
 *
 * Non-Windows agents stream raw JPEG frames (legacy screen sharing).
 *
 * Windows agents run an RDP bridge: the user logs in with a Windows
 * account and gets a real RDP session (own virtual display, resolution
 * that follows this window, audio both ways). Everything rides inside the
 * existing opaque VNC tunnel, using the in-band protocol documented at the
 * top of `agent/src/vnc/rdp.rs`:
 *   agent → viewer: [0x01]+JPEG frame | [0x02]+rate(u32le)+channels(u8)+PCM | [0x03]+JSON status
 *   viewer → agent: JSON text messages | [0x02]+PCM s16le microphone
 */

/**
 * How often the viewer sends the empty keepalive frame. Far below the agent's
 * 30 min idle bound (agent `VNC_IDLE_EVICT_AFTER`), and the same cadence as the
 * terminals, so it also keeps the upstream leg warm.
 */
export const VNC_CLIENT_KEEPALIVE_MS = 20_000;

/**
 * VEZHA-26 R4v: how long the viewer waits for the agent to acknowledge `rdp_login`.
 * A bridge agent answers with a `rdp_connecting` status right away; a pre-bridge
 * (legacy) Windows agent ignores the login and never answers.
 */
export const RDP_LOGIN_ACK_TIMEOUT_MS = 15_000;

/**
 * VEZHA-26 R4v: upper bound from the login to the first desktop. It must stay above
 * everything the agent can spend before it reports its own error, so the agent's message
 * (not this generic timeout) is what the user sees. The agent's budget (agent/src/vnc/
 * rdp.rs `run`, rdp_host.rs `HostGuard::acquire_blocking`): up to 20 s for the host
 * guard (40 polls of a 250 ms connect timeout plus a 250 ms sleep), then its own 30 s
 * connect timeout = 50 s, plus 25 s margin for the `sc start TermService` / `reg`
 * subprocesses and scheduling = 75 s.
 */
export const RDP_CONNECT_TIMEOUT_MS = 75_000;

/** Longest agent error text shown (agent messages embed library error text). */
const MAX_AGENT_TEXT = 300;

const TAG_FRAME = 0x01;
const TAG_AUDIO = 0x02;
const TAG_STATUS = 0x03;
/** First byte of a raw JPEG (SOI): what a pre-bridge Windows agent sends instead of a tag. */
const LEGACY_JPEG_BYTE = 0xff;

type RdpState = 'idle' | 'connecting' | 'connected' | 'error';

/**
 * Why a Windows session cannot start although the socket is up:
 * `legacy` = raw JPEG frames arrived (pre-bridge agent), `no_ack` = no login
 * acknowledgement and no frames in time for the FIRST login (the agent may be too old),
 * `no_ack_retry` = no acknowledgement for a login sent on a connection whose bridge already
 * answered (it is alive but busy or hung: a second `rdp_login` is ignored, so "too old" would
 * be wrong), `timeout` = acknowledged but no desktop in time.
 */
export type RdpProblem = 'none' | 'legacy' | 'no_ack' | 'no_ack_retry' | 'timeout';

/**
 * Agent-supplied text (an error code and message) as bounded display text: only
 * strings are accepted, control characters are dropped and the length is capped.
 * It is rendered with text interpolation, which Angular escapes (this component has
 * no HTML sink), so it is deliberately NOT passed through `escapeHtml`: that would
 * show a literal `&lt;`. Use `escapeHtml` if it is ever put into an HTML string.
 */
function agentText(value: unknown): string {
  if (typeof value !== 'string') return '';
  const clean = value
    // eslint-disable-next-line no-control-regex
    .replace(/[\u{0}-\u{1f}\u{7f}-\u{9f}\u{2028}\u{2029}]+/gu, ' ')
    // invisible formatting that reorders or hides text: zero-width (U+200B-200F, U+2060,
    // U+FEFF), bidi overrides, embeddings and isolates (U+202A-202E, U+2066-2069), the Arabic
    // letter mark (U+061C), the invisible operators (U+2061-2064), the deprecated formatting
    // controls (U+206A-206F), the soft hyphen (U+00AD) and the tag characters (U+E0000-E007F)
    .replace(
      /[\u{ad}\u{61c}\u{200b}-\u{200f}\u{202a}-\u{202e}\u{2060}-\u{2064}\u{2066}-\u{2069}\u{206a}-\u{206f}\u{feff}\u{e0000}-\u{e007f}]/gu,
      '',
    )
    .trim();
  if (clean.length <= MAX_AGENT_TEXT) return clean;
  // the cap counts UTF-16 units: never cut between the halves of a surrogate pair
  let end = MAX_AGENT_TEXT;
  const last = clean.charCodeAt(end - 1);
  const next = clean.charCodeAt(end);
  if (last >= 0xd800 && last <= 0xdbff && next >= 0xdc00 && next <= 0xdfff) end -= 1;
  return `${clean.slice(0, end)}...`;
}

const MIC_RATE_MIN = 8_000;
const MIC_RATE_MAX = 192_000;
const MIC_PACKET_MIN = 64;
const MIC_PACKET_MAX = 65_536;

function intIn(value: unknown, min: number, max: number): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= min && value <= max;
}

/**
 * The format of a `mic_open` status, or `null` when a number is missing or out of range: the
 * agent's numbers size a buffer and drive the resampler, so a bad one (1e9, NaN, negative, a
 * string) must not reach them. Integers only: `rate` 8000..192000, `channels` 1 or 2,
 * `packet_size` 64..65536.
 */
function validMicFormat(status: RdpStatus): MicFormat | null {
  const { rate, channels, packet_size: packetSize } = status;
  if (!intIn(rate, MIC_RATE_MIN, MIC_RATE_MAX)) return null;
  if (!intIn(channels, 1, 2)) return null;
  if (!intIn(packetSize, MIC_PACKET_MIN, MIC_PACKET_MAX)) return null;
  return { rate, channels, packetSize };
}

interface MicFormat {
  rate: number;
  channels: number;
  packetSize: number;
}

interface RdpStatus {
  type: string;
  message?: unknown;
  code?: unknown;
  rate?: unknown;
  channels?: unknown;
  packet_size?: unknown;
}

@Component({
  selector: 'app-vnc',
  standalone: true,
  imports: [
    NzCardModule,
    NzTagModule,
    NzIconModule,
    NzButtonModule,
    NzInputModule,
    TranslateModule,
    LoadingSpinnerComponent,
  ],
  templateUrl: './vnc.component.html',
  styleUrl: './vnc.component.scss',
})
export class VncComponent implements OnInit, AfterViewInit, OnDestroy {
  private readonly serverService = inject(ServerService);
  private readonly wsService = inject(WebSocketService);

  readonly clusterId = input.required<string>();
  readonly serverId = input.required<string>();
  readonly vncCanvas = viewChild<ElementRef<HTMLCanvasElement>>('vncCanvas');
  readonly vncWrap = viewChild('vncWrap', { read: ElementRef });

  readonly server = signal<Server | null>(null);
  readonly loading = signal(false);
  readonly errorMessage = signal('');
  readonly connected = signal(false);
  /** VEZHA-221: access to this server was revoked; the socket stopped retrying. */
  readonly revoked = signal(false);

  /** Windows agents use the RDP bridge; everything else the legacy stream. */
  readonly isWindows = computed(() => (this.server()?.os ?? '').toLowerCase().includes('win'));
  readonly rdpState = signal<RdpState>('idle');
  readonly rdpError = signal('');
  /** VEZHA-26 R4v: legacy agent / no acknowledgement / connect timeout (see {@link RdpProblem}). */
  readonly rdpProblem = signal<RdpProblem>('none');
  /** True after a reconnect dropped a live login: the password is gone, ask again. */
  readonly reloginNeeded = signal(false);
  readonly username = signal('');
  readonly password = signal('');
  readonly micOn = signal(false);
  /** True while the remote session has an app recording (the agent asked for the mic). */
  readonly micWanted = signal(false);
  readonly micError = signal('');

  /** VEZHA-242: "agent restarted: new session" notice (role=status). */
  readonly restartBanner = new RestartBanner();
  /**
   * True from a reconnect until the first frame of the NEW session arrives:
   * the canvas still holds the dead session's last frame, which is dimmed so
   * it is not mistaken for live content (QA, VEZHA-242).
   */
  readonly awaitingFrame = signal(false);

  private wsConn: ReconnectingConnection | null = null;
  private canvasWidth = 0;
  private canvasHeight = 0;

  /** VEZHA-26 R4v: login acknowledgement / connect deadlines (cleared on every outcome). */
  private ackTimer: ReturnType<typeof setTimeout> | null = null;
  /** True once the agent sent any bridge status on the CURRENT socket connection. */
  private bridgeAnswered = false;
  private connectTimer: ReturnType<typeof setTimeout> | null = null;
  private resizeObserver: ResizeObserver | null = null;
  private resizeTimer: ReturnType<typeof setTimeout> | null = null;

  // audio out
  private audioCtx: AudioContext | null = null;
  private audioNextTime = 0;

  // microphone
  private micStream: MediaStream | null = null;
  private micCtx: AudioContext | null = null;
  private micProc: ScriptProcessorNode | null = null;
  private micFormat: MicFormat | null = null;
  private micPending: number[] = [];
  private micPos = 0;

  ngOnInit(): void {
    this.loadServer();
  }

  ngAfterViewInit(): void {
    // Canvas init happens after server load
  }

  ngOnDestroy(): void {
    this.stopMic();
    this.restartBanner.hide();
    this.resizeObserver?.disconnect();
    if (this.resizeTimer) clearTimeout(this.resizeTimer);
    this.password.set('');
    this.clearLoginTimers();
    void this.audioCtx?.close().catch(() => undefined);
    this.wsConn?.close();
  }

  // ───────────────────────── login ─────────────────────────

  onUsername(event: Event): void {
    this.username.set((event.target as HTMLInputElement).value);
  }

  onPassword(event: Event): void {
    this.password.set((event.target as HTMLInputElement).value);
  }

  onLoginSubmit(event: Event): void {
    event.preventDefault();
    const username = this.username().trim();
    if (!username) return;
    // VEZHA-26 R4v: the password lives only in this call: it goes into the one
    // login frame and is gone afterwards (signal and input element), so it is
    // never kept for a later reconnect, never logged and never stored.
    const password = this.password();
    this.password.set('');
    const form = event.target as HTMLFormElement | null;
    const field = form?.elements?.namedItem?.('password');
    if (field instanceof HTMLInputElement) field.value = '';
    this.rdpError.set('');
    this.rdpProblem.set('none');
    this.reloginNeeded.set(false);
    this.rdpState.set('connecting');
    this.ensureAudio();
    this.sendLogin(username, password);
  }

  private sendLogin(username: string, password: string): void {
    const { width, height } = this.targetSize();
    this.sendInputEvent({ type: 'rdp_login', username, password, width, height });
    this.startLoginTimers();
  }

  private clearLoginTimers(): void {
    if (this.ackTimer) clearTimeout(this.ackTimer);
    if (this.connectTimer) clearTimeout(this.connectTimer);
    this.ackTimer = null;
    this.connectTimer = null;
  }

  private startLoginTimers(): void {
    this.clearLoginTimers();
    this.ackTimer = setTimeout(() => {
      this.ackTimer = null;
      // No status and no frames. On a connection whose bridge has answered before, this is a
      // retry the live bridge ignores (it handles one login), not an agent that predates the
      // bridge: do not tell the user to update the agent.
      this.failLogin(this.bridgeAnswered ? 'no_ack_retry' : 'no_ack');
    }, RDP_LOGIN_ACK_TIMEOUT_MS);
    this.connectTimer = setTimeout(() => {
      this.connectTimer = null;
      this.failLogin('timeout');
    }, RDP_CONNECT_TIMEOUT_MS);
  }

  private failLogin(problem: Exclude<RdpProblem, 'none'>): void {
    this.clearLoginTimers();
    this.rdpProblem.set(problem);
    this.rdpError.set('');
    this.rdpState.set('error');
  }

  /** Remote desktop size that fills this page (mirrors the canvas CSS limits). */
  private targetSize(): { width: number; height: number } {
    const wrap = this.vncWrap()?.nativeElement as HTMLElement | undefined;
    const width = Math.max(640, Math.floor(wrap?.clientWidth || 1280));
    const height = Math.max(480, Math.floor((typeof window !== 'undefined' ? window.innerHeight : 800) - 200));
    return { width, height };
  }

  private watchResize(): void {
    if (this.resizeObserver || typeof ResizeObserver === 'undefined') return;
    const wrap = this.vncWrap()?.nativeElement as HTMLElement | undefined;
    if (!wrap) return;
    this.resizeObserver = new ResizeObserver(() => {
      if (this.rdpState() !== 'connected') return;
      if (this.resizeTimer) clearTimeout(this.resizeTimer);
      this.resizeTimer = setTimeout(() => {
        const { width, height } = this.targetSize();
        this.sendInputEvent({ type: 'resize', width, height });
      }, 400);
    });
    this.resizeObserver.observe(wrap);
  }

  sendCtrlAltDel(): void {
    this.sendInputEvent({ type: 'ctrl_alt_del' });
    this.vncCanvas()?.nativeElement.focus();
  }

  // ───────────────────────── input ─────────────────────────

  onMouseMove(event: MouseEvent): void {
    this.sendMouseEvent('mousemove', event);
  }

  onMouseDown(event: MouseEvent): void {
    this.vncCanvas()?.nativeElement.focus();
    this.sendMouseEvent('mousedown', event);
  }

  onMouseUp(event: MouseEvent): void {
    this.sendMouseEvent('mouseup', event);
  }

  onWheel(event: WheelEvent): void {
    event.preventDefault();
    const pos = this.canvasPoint(event);
    if (!pos) return;
    this.sendInputEvent({ type: 'wheel', x: pos.x, y: pos.y, dx: event.deltaX, dy: event.deltaY });
  }

  onKeyDown(event: KeyboardEvent): void {
    event.preventDefault();
    this.sendInputEvent({ type: 'keydown', key: event.key, code: event.code });
  }

  onKeyUp(event: KeyboardEvent): void {
    event.preventDefault();
    this.sendInputEvent({ type: 'keyup', key: event.key, code: event.code });
  }

  // ───────────────────────── loading / socket ─────────────────────────

  private loadServer(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.serverService.getById(this.clusterId(), this.serverId()).subscribe({
      next: (server) => {
        this.server.set(server);
        this.loading.set(false);
        setTimeout(() => this.initVnc(), 0);
      },
      error: (err: unknown) => {
        this.loading.set(false);
        if (err instanceof HttpErrorResponse) {
          this.errorMessage.set(`Failed to load server: ${err.statusText}`);
        } else {
          this.errorMessage.set('Failed to load server.');
        }
      },
    });
  }

  private initVnc(): void {
    const canvas = this.vncCanvas()?.nativeElement;
    if (!canvas) return;

    this.wsConn = this.wsService.connectReconnecting(
      `/api/clusters/${this.clusterId()}/servers/${this.serverId()}/vnc`,
      {
        // VEZHA-221: after a disconnect ask the server's detail route why;
        // a 403/404 means access was revoked and the socket stops retrying.
        accessProbeUrl: serverAccessProbeUrl(this.clusterId(), this.serverId()),
        onRevoked: () => {
          this.restartBanner.hide();
          this.connected.set(false);
          this.revoked.set(true);
        },
        // VEZHA-147: the agent stopped the capture: the session is over for
        // good (no reconnect). The view shows the disconnected state.
        onSessionEnded: () => {
          this.restartBanner.hide();
          this.connected.set(false);
          this.awaitingFrame.set(false);
        },
        // VEZHA-242: the agent opened a NEW VNC/RDP session. The canvas
        // cannot keep a session, so say so for a few seconds. Never for the
        // first connect (the service does not call this) or after a
        // revocation.
        onReconnected: () => {
          if (this.revoked()) return;
          this.awaitingFrame.set(true);
          this.restartBanner.show();
        },
        // VNC frames arrive ~10 fps, so anything past 10 s of silence
        // is almost certainly a stall. Be more aggressive than the
        // terminal's 75 s here. (An idle RDP desktop sends no frames,
        // so Windows sessions get the generous threshold instead.)
        staleThresholdMs: this.isWindows() ? 120_000 : 15_000,
        // Empty-frame client keepalive (VEZHA-222). The agent reaps a VNC
        // session after 30 min without any message from the backend, and a
        // viewer that only watches sends no input. A zero-length frame
        // stamps the agent's activity and goes no further: the agent returns
        // before the input layer (RFB injector / RDP bridge), and the backend
        // relays it like any binary frame.
        clientKeepaliveMs: VNC_CLIENT_KEEPALIVE_MS,
        onOpen: () => {
          this.connected.set(true);
          // a new connection is a new tunnel session: the bridge has not answered on it yet
          this.bridgeAnswered = false;
          // After a reconnect the agent has a fresh session and the password
          // is gone (not kept past the login frame, VEZHA-26 R4v): show the
          // login form again with the user name filled in.
          const st = this.rdpState();
          if (st === 'connected' || st === 'connecting') {
            this.clearLoginTimers();
            this.rdpState.set('idle');
            this.reloginNeeded.set(true);
          }
        },
        onReconnecting: () => this.connected.set(false),
        onMessage: (ev) => this.onSocketMessage(ev.data as ArrayBuffer),
      },
    );
  }

  private onSocketMessage(data: ArrayBuffer): void {
    if (!data || data.byteLength === 0) return;
    if (!this.isWindows()) {
      this.awaitingFrame.set(false);
      this.drawJpeg(data);
      return;
    }
    const tag = new Uint8Array(data, 0, 1)[0];
    if (tag === LEGACY_JPEG_BYTE) {
      this.onLegacyFrame();
      return;
    }
    switch (tag) {
      case TAG_FRAME:
        this.awaitingFrame.set(false);
        this.drawJpeg(data.slice(1));
        break;
      case TAG_AUDIO:
        this.playAudio(data);
        break;
      case TAG_STATUS:
        this.onStatus(data);
        break;
      default:
        break;
    }
  }

  /**
   * A raw JPEG (first byte 0xFF) on a Windows server: the agent predates the RDP
   * bridge and will never answer `rdp_login`. It is not drawn (this view is the
   * bridge viewer); the user is told what to do instead of seeing a blank page.
   */
  private onLegacyFrame(): void {
    if (this.rdpState() === 'connected') return;
    if (this.rdpProblem() !== 'legacy') this.failLogin('legacy');
  }

  private onStatus(data: ArrayBuffer): void {
    let status: RdpStatus;
    try {
      status = JSON.parse(new TextDecoder().decode(new Uint8Array(data, 1))) as RdpStatus;
    } catch {
      return;
    }
    // `null`, a number or an array parses but is not a status: not an ack either
    if (status === null || typeof status !== 'object' || Array.isArray(status)) return;
    // Any bridge status is the login acknowledgement: the agent is new enough.
    this.bridgeAnswered = true;
    if (this.ackTimer) {
      clearTimeout(this.ackTimer);
      this.ackTimer = null;
    }
    switch (status.type) {
      case 'rdp_connecting':
        this.rdpProblem.set('none');
        this.rdpState.set('connecting');
        // A late answer after a `no_ack` finds both deadlines gone: arm the connect one again,
        // so the view cannot stay on "connecting" for ever.
        if (!this.connectTimer) {
          this.connectTimer = setTimeout(() => {
            this.connectTimer = null;
            this.failLogin('timeout');
          }, RDP_CONNECT_TIMEOUT_MS);
        }
        break;
      case 'rdp_connected':
        this.clearLoginTimers();
        this.rdpProblem.set('none');
        this.rdpState.set('connected');
        this.rdpError.set('');
        this.watchResize();
        setTimeout(() => this.vncCanvas()?.nativeElement.focus(), 0);
        break;
      case 'rdp_error':
        // Wrong password etc.: show the reason (as text) and ask again; never re-send.
        this.clearLoginTimers();
        this.rdpProblem.set('none');
        this.rdpState.set('error');
        this.rdpError.set(this.agentErrorText(status));
        break;
      case 'mic_open': {
        const format = validMicFormat(status);
        // out of range or not a number: ignore the message, keep whatever state there was
        if (!format) break;
        this.micFormat = format;
        this.micPending = [];
        this.micWanted.set(true);
        break;
      }
      case 'mic_close':
        this.micFormat = null;
        this.micWanted.set(false);
        break;
      default:
        break;
    }
  }

  /** "[code] message" from an `rdp_error` status, as bounded plain text. */
  private agentErrorText(status: RdpStatus): string {
    const code = agentText(status.code);
    const message = agentText(status.message);
    if (code && message) return `[${code}] ${message}`;
    return message || code || 'Remote Desktop connection failed';
  }

  // ───────────────────────── drawing ─────────────────────────

  private drawJpeg(buffer: ArrayBuffer): void {
    const canvas = this.vncCanvas()?.nativeElement;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const blob = new Blob([buffer], { type: 'image/jpeg' });
    const url = URL.createObjectURL(blob);
    const img = new Image();
    img.onload = () => {
      if (canvas.width !== img.width || canvas.height !== img.height) {
        canvas.width = img.width;
        canvas.height = img.height;
        this.canvasWidth = img.width;
        this.canvasHeight = img.height;
      }
      ctx?.drawImage(img, 0, 0);
      URL.revokeObjectURL(url);
    };
    img.onerror = () => URL.revokeObjectURL(url);
    img.src = url;
  }

  private canvasPoint(event: MouseEvent): { x: number; y: number } | null {
    const canvas = this.vncCanvas()?.nativeElement;
    if (!canvas || !this.wsConn?.isConnected()) return null;
    if (this.canvasWidth === 0 || this.canvasHeight === 0) return null;

    const rect = canvas.getBoundingClientRect();
    const scaleX = this.canvasWidth / rect.width;
    const scaleY = this.canvasHeight / rect.height;
    return {
      x: Math.round((event.clientX - rect.left) * scaleX),
      y: Math.round((event.clientY - rect.top) * scaleY),
    };
  }

  private sendMouseEvent(type: string, event: MouseEvent): void {
    const pos = this.canvasPoint(event);
    if (!pos) return;
    this.sendInputEvent({ type, x: pos.x, y: pos.y, button: event.button });
  }

  private sendInputEvent(data: Record<string, unknown>): void {
    this.wsConn?.send(new TextEncoder().encode(JSON.stringify(data)));
  }

  // ───────────────────────── audio out ─────────────────────────

  private audioContextClass(): typeof AudioContext | null {
    if (typeof window === 'undefined') return null;
    const w = window as unknown as { AudioContext?: typeof AudioContext; webkitAudioContext?: typeof AudioContext };
    return w.AudioContext ?? w.webkitAudioContext ?? null;
  }

  /** Create/resume the playback context; must run from a user gesture (the login click). */
  private ensureAudio(): void {
    const Ctx = this.audioContextClass();
    if (!Ctx) return;
    if (!this.audioCtx) this.audioCtx = new Ctx();
    void this.audioCtx.resume().catch(() => undefined);
  }

  private playAudio(data: ArrayBuffer): void {
    const ctx = this.audioCtx;
    if (!ctx || data.byteLength <= 6) return;
    const view = new DataView(data);
    const rate = view.getUint32(1, true);
    const channels = view.getUint8(5);
    if (channels < 1 || channels > 2 || rate < 8000 || rate > 96000) return;
    const frames = Math.floor((data.byteLength - 6) / (2 * channels));
    if (frames === 0) return;

    const buf = ctx.createBuffer(channels, frames, rate);
    for (let ch = 0; ch < channels; ch++) {
      const out = buf.getChannelData(ch);
      for (let i = 0; i < frames; i++) {
        out[i] = view.getInt16(6 + (i * channels + ch) * 2, true) / 32768;
      }
    }
    const src = ctx.createBufferSource();
    src.buffer = buf;
    src.connect(ctx.destination);
    // Keep a small jitter buffer; if we fell far behind, resync instead of lagging.
    const now = ctx.currentTime;
    if (this.audioNextTime < now + 0.03 || this.audioNextTime > now + 1.0) {
      this.audioNextTime = now + 0.08;
    }
    src.start(this.audioNextTime);
    this.audioNextTime += buf.duration;
  }

  // ───────────────────────── microphone ─────────────────────────

  async toggleMic(): Promise<void> {
    if (this.micOn()) {
      this.stopMic();
      return;
    }
    this.micError.set('');
    const Ctx = this.audioContextClass();
    if (!Ctx || !navigator.mediaDevices?.getUserMedia) {
      this.micError.set('Microphone is not available in this browser');
      return;
    }
    try {
      this.micStream = await navigator.mediaDevices.getUserMedia({
        audio: { echoCancellation: true, noiseSuppression: true, channelCount: 1 },
      });
    } catch {
      this.micError.set('Microphone access was denied');
      return;
    }
    this.micCtx = new Ctx();
    const source = this.micCtx.createMediaStreamSource(this.micStream);
    // ScriptProcessor is deprecated but universally available and enough for
    // 16-bit mono speech; it must be connected to run in some browsers.
    this.micProc = this.micCtx.createScriptProcessor(2048, 1, 1);
    this.micProc.onaudioprocess = (e) => this.onMicSamples(e.inputBuffer.getChannelData(0), e.inputBuffer.sampleRate);
    source.connect(this.micProc);
    this.micProc.connect(this.micCtx.destination);
    this.micPos = 0;
    this.micPending = [];
    this.micOn.set(true);
  }

  private stopMic(): void {
    this.micProc?.disconnect();
    this.micProc = null;
    this.micStream?.getTracks().forEach((t) => t.stop());
    this.micStream = null;
    void this.micCtx?.close().catch(() => undefined);
    this.micCtx = null;
    this.micPending = [];
    this.micOn.set(false);
  }

  /** Resample to the rate/channels the agent announced and send fixed-size packets. */
  private onMicSamples(input: Float32Array, inRate: number): void {
    const fmt = this.micFormat;
    if (!fmt || fmt.packetSize <= 0 || !this.wsConn?.isConnected()) return;

    const step = inRate / fmt.rate;
    let pos = this.micPos;
    while (pos < input.length - 1) {
      const i = Math.floor(pos);
      const frac = pos - i;
      const sample = input[i] * (1 - frac) + input[i + 1] * frac;
      const s16 = Math.max(-32768, Math.min(32767, Math.round(sample * 32767)));
      for (let c = 0; c < fmt.channels; c++) this.micPending.push(s16);
      pos += step;
    }
    // Carry the fractional position into the next block (never negative).
    this.micPos = Math.max(0, pos - input.length);

    const samplesPerPacket = fmt.packetSize / 2;
    while (this.micPending.length >= samplesPerPacket) {
      const chunk = this.micPending.splice(0, samplesPerPacket);
      const out = new Uint8Array(1 + fmt.packetSize);
      out[0] = TAG_AUDIO;
      const dv = new DataView(out.buffer);
      for (let i = 0; i < chunk.length; i++) dv.setInt16(1 + i * 2, chunk[i], true);
      this.wsConn.send(out);
    }
  }
}
