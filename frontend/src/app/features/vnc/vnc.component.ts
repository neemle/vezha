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

/**
 * VEZHA-26 R4v-2 (G4b): how long a connected Remote Desktop session may take to paint its first
 * frame before the viewer says so. The agent sends the first full-screen frame right after
 * `rdp_connected`; a session that connects but paints nothing (still starting, locked console,
 * agent not encoding) would otherwise be a black canvas with no message.
 */
export const RDP_FIRST_FRAME_TIMEOUT_MS = 12_000;

/**
 * VEZHA-26 R4v-2 (G4b/G4c): the same for the legacy stream and for a server whose `os` is
 * unknown: a legacy agent sends ~10 fps from the moment the socket opens, so 10 s without a
 * single picture means there is none to show (no graphical session, a service agent that
 * waits for `rdp_login`, an agent that is offline behind the socket).
 */
export const LEGACY_FIRST_FRAME_TIMEOUT_MS = 10_000;

/**
 * VEZHA-26 E-VIEW-2 (QA F3): how long a desktop stream that the agent said it has (`capture:
 * legacy`) may deliver no frame before the viewer reconnects. The agent's capture loop sends a frame
 * at least every 5 s even when the screen does not change, and its own empty heartbeat (every 15 s
 * on a session that was taken over by the bridge) keeps the socket's 120 s stall watchdog fed, so
 * only a frame counts here. A stream that was alive and went silent is a dead capture loop, which a
 * reconnect (a new agent-side session, a new loop) repairs.
 */
export const DESKTOP_STALL_RECONNECT_MS = 15_000;

/**
 * VEZHA-26 E-VIEW-3 (QA F-QA-5): how long after a sign-in ended the viewer gives the agent's
 * restarted capture loop to send its first raw frame before "Back to the screen" asks for a new
 * session. The restarted loop's first frame follows the `rdp_error` by 0.55-0.6 s on a release
 * agent (3.2 s in a debug build); a click inside that time reconnected for nothing, so the click
 * waits for the frame (a frame drawn meanwhile ends the wait) up to this deadline counted from the
 * END of the sign-in. An agent that never restarts its stream (every agent from before E-VIEW-2)
 * costs the user that wait once, then gets the new session as before. A click later than this
 * after the end asks at once.
 */
export const BACK_RESUME_WAIT_MS = 2_000;

/** VEZHA-26 R4v-2: cadence of the status monitor (frame age, black-frame sampling). */
export const VNC_MONITOR_TICK_MS = 1_000;

/** VEZHA-26 R4v-2 (G4d): a decoded frame is sampled at most this often. */
export const BLACK_SAMPLE_INTERVAL_MS = 2_000;

/** VEZHA-26 R4v-2 (G4d): consecutive black samples (each of a newer frame) before the hint shows. */
export const BLACK_SAMPLES_FOR_HINT = 3;

/** VEZHA-26 E-VIEW: the viewer's capability probe (an input message) and the agent's answer (a `0x03` status). */
export const VNC_PROBE_TYPE = 'vnc_probe';
export const VNC_HELLO_TYPE = 'vnc_hello';

/**
 * VEZHA-26 E-VIEW: the probe is sent when the socket opens and again after each of these delays
 * until the agent answers. The first one can reach the agent before its session is registered
 * (the agent drops it), and an agent from before the hello never answers: three small messages are
 * all it costs, then the viewer goes by what it knows without the hello.
 */
export const VNC_PROBE_RETRY_MS: readonly number[] = [1_500, 4_000];

/**
 * VEZHA-26 E-VIEW: the first agent version that is known to carry the Windows RDP bridge (0.8.36 is
 * the release after the bridge landed). Only a hint for an agent that sends no hello: the version of
 * the bridge's first builds (0.8.35) is shared with agents from before it, so a version below this
 * is "probably before the bridge", never a proof, and it only decides whether the sign-in is OFFERED
 * next to a console picture the agent really sends; a server whose agent stays silent is not
 * judged by it.
 */
export const BRIDGE_MIN_AGENT_VERSION = '0.8.36';

/**
 * Whether `version` (`1.2.3`, `v1.2.3-rc1`) is a release before `min`. An empty, missing or
 * unparsable version is NOT before anything (nothing is claimed about an agent that did not say).
 */
export function agentVersionBefore(version: string | null | undefined, min: string): boolean {
  const parse = (v: string): number[] | null => {
    const m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(v.trim());
    return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
  };
  const have = parse(version ?? '');
  const want = parse(min);
  if (!have || !want) return false;
  for (let i = 0; i < 3; i++) {
    if (have[i] !== want[i]) return have[i] < want[i];
  }
  return false;
}

/**
 * What the agent said about its session in the `vnc_hello` (VEZHA-26 E-VIEW): `capture` is
 * `legacy` when it streams the desktop of the machine as raw JPEG frames and `none` when the
 * machine has no desktop for it (a Windows service); `rdpBridge` is whether a Windows sign-in is
 * understood. Documented at the top of `agent/src/vnc/hello.rs`.
 */
export interface AgentCapabilities {
  capture: 'legacy' | 'none';
  rdpBridge: boolean;
  version: string;
  os: string;
}

/** Side of the square the canvas is shrunk to for the black test (1024 pixels, never stored or sent). */
const BLACK_SAMPLE_SIDE = 32;
/** A sample is black when its mean luma is below this and no pixel reaches the peak below. */
const BLACK_MEAN_LUMA = 2.5;
const BLACK_PEAK_LUMA = 32;

/**
 * Whether a sampled RGBA pixel block is uniformly black (VEZHA-26 R4v-2, G4d): the mean luma
 * is below 2.5 and no pixel reaches 32 (of 255). Alpha is ignored. An empty block is "not black"
 * (nothing was measured, so nothing is claimed).
 */
export function frameLooksBlack(rgba: ArrayLike<number>): boolean {
  const pixels = Math.floor(rgba.length / 4);
  if (pixels === 0) return false;
  let sum = 0;
  let peak = 0;
  for (let i = 0; i < pixels; i++) {
    const luma = 0.2126 * rgba[i * 4] + 0.7152 * rgba[i * 4 + 1] + 0.0722 * rgba[i * 4 + 2];
    sum += luma;
    if (luma > peak) peak = luma;
  }
  return sum / pixels < BLACK_MEAN_LUMA && peak < BLACK_PEAK_LUMA;
}

/**
 * Whether the server's `os` names Windows: `windows`, `Windows 11 Pro`, `win32`, `Microsoft
 * Windows Server 2022`. A plain substring test would also match `Darwin` (macOS), which uses the
 * legacy stream, so `win` must start a word.
 */
export function isWindowsOs(os: string | null | undefined): boolean {
  return /(^|[^a-z])win(dows|32|64)?([^a-z]|$)/i.test(os ?? '');
}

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
 * `no_ack` = no login acknowledgement and no frames in time for the FIRST login (the agent may be
 * too old), `no_ack_retry` = no acknowledgement for a login sent on a connection whose bridge
 * already answered (it is alive but busy or hung: a second `rdp_login` is ignored, so "too old"
 * would be wrong), `timeout` = acknowledged but no desktop in time.
 *
 * (Before VEZHA-26 E-VIEW a `legacy` member said "raw JPEG frames arrived, so the agent predates the
 * bridge". That was wrong for the agent of a user session, whose capture loop sends raw frames
 * and which has the bridge: raw frames are now drawn, see {@link ViewerPath}.)
 */
export type RdpProblem = 'none' | 'no_ack' | 'no_ack_retry' | 'timeout';

/**
 * Which stream the viewer reads (VEZHA-26 R4v-2, G4c; E-VIEW). `rdp` = the Windows bridge (tagged
 * messages; nothing to see until a login), `legacy` = raw JPEG frames of the desktop of the
 * machine (the sign-in may be offered next to it, see `bridgeOffered`). The agent's own `vnc_hello`
 * decides when it came. Without one it comes from the server's `os` when that is filled in, and a
 * raw frame from an agent whose server is Windows moves it to `legacy` (the agent of a user
 * session); otherwise from the first message the agent sends (a raw frame starts with 0xFF, a
 * bridge message with 0x01..0x03), and until then it is `unknown`: both modes are offered.
 */
export type ViewerPath = 'rdp' | 'legacy' | 'unknown';

/**
 * A picture that never came (VEZHA-26 R4v-2, G4b): the Remote Desktop session is connected but
 * painted nothing, the legacy stream sent no frame, or an `unknown` server sent nothing at all.
 */
export type FrameProblem = 'none' | 'no_frame_rdp' | 'no_frame_legacy' | 'no_frame_unknown';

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
  /** `vnc_hello` (E-VIEW) */
  capture?: unknown;
  rdp_bridge?: unknown;
  agent_version?: unknown;
  os?: unknown;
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

  /** The server reports a Windows operating system. */
  readonly isWindows = computed(() => isWindowsOs(this.server()?.os));
  /** VEZHA-26 R4v-2 (G4c): what the first message of the agent showed (`null` until one arrives). */
  readonly detectedPath = signal<'rdp' | 'legacy' | null>(null);
  /**
   * VEZHA-26 E-VIEW: what the agent said about its session in the `vnc_hello` (`null` until it
   * answers the probe, and for ever for an agent from before the hello). It is the explicit
   * signal: when it is there nothing is inferred from the first frame or from `os`.
   */
  readonly agentCaps = signal<AgentCapabilities | null>(null);
  /**
   * What to show. The agent's hello decides: `legacy` capture = the desktop frames, `none` = the
   * login (a service has no desktop). Without a hello: Windows agents use the RDP bridge; everything
   * else the legacy stream, and an agent that streams raw frames to a Windows server is the
   * agent of a user session, whose desktop is drawn (it used to be mistaken for an agent from
   * before the bridge). When the server does not report an `os` the path is decided by the first
   * message of the agent (G4c), and until then it is `unknown` (both modes are offered), never
   * silently "legacy".
   */
  readonly viewerPath = computed<ViewerPath>(() => {
    const caps = this.agentCaps();
    if (caps) return caps.capture === 'legacy' ? 'legacy' : 'rdp';
    if (this.detectedPath() === 'legacy') return 'legacy';
    if ((this.server()?.os ?? '').trim() !== '') return this.isWindows() ? 'rdp' : 'legacy';
    return this.detectedPath() ?? 'unknown';
  });
  readonly isRdp = computed(() => this.viewerPath() === 'rdp');
  /**
   * A genuinely pre-bridge agent, by version: no hello, a Windows server whose agent streams the
   * desktop, and a version below the first bridge release (an unknown version claims nothing).
   * Its sign-in is not offered: the desktop picture is shown with a note.
   */
  readonly preBridgeAgent = computed(
    () =>
      !this.agentCaps() &&
      this.isWindows() &&
      this.viewerPath() === 'legacy' &&
      agentVersionBefore(this.server()?.agentVersion, BRIDGE_MIN_AGENT_VERSION),
  );
  /**
   * Whether a Windows sign-in (`rdp_login`) is worth offering: the hello says so; without one,
   * on the bridge path it is the only way in, and next to a desktop picture it is offered
   * unless the agent is pre-bridge by version. An `unknown` path has its own rule (`showLogin`).
   */
  readonly bridgeOffered = computed(() => {
    const caps = this.agentCaps();
    if (caps) return caps.rdpBridge;
    const path = this.viewerPath();
    if (path === 'rdp') return true;
    return path === 'legacy' && this.isWindows() && !this.preBridgeAgent();
  });
  /** The agent says it has neither a desktop to stream nor a bridge: there is nothing to show here. */
  readonly nothingToShow = computed(() => {
    const caps = this.agentCaps();
    return !!caps && caps.capture === 'none' && !caps.rdpBridge;
  });
  /** The user opened the sign-in form next to the desktop picture (only a `legacy` path has this choice). */
  readonly loginOpen = signal(false);
  /** Translation key of the path name in the diagnostic line (flat keys: the locale files keep `vnc` one level deep). */
  readonly pathLabelKey = computed(() => {
    const path = this.viewerPath();
    if (path === 'legacy' && this.bridgeOffered()) return 'vnc.pathLegacyBridge';
    return path === 'rdp' ? 'vnc.pathRdp' : path === 'legacy' ? 'vnc.pathLegacy' : 'vnc.pathUnknown';
  });
  /** Where the path came from, for the diagnostic line: the agent's hello, the server's `os`, the agent's first message, or nothing yet. */
  readonly pathSource = computed<'agent' | 'os' | 'detected' | 'none'>(() => {
    if (this.agentCaps()) return 'agent';
    if (this.detectedPath() === 'legacy') return 'detected';
    if ((this.server()?.os ?? '').trim() !== '') return 'os';
    return this.detectedPath() ? 'detected' : 'none';
  });
  readonly rdpState = signal<RdpState>('idle');
  readonly rdpError = signal('');
  /** VEZHA-26 R4v-2 (G4b): the picture that never came (see {@link FrameProblem}). */
  readonly frameProblem = signal<FrameProblem>('none');
  /** True once a frame was decoded and drawn on this socket connection. */
  readonly hasFrame = signal(false);
  /** Whole seconds since the last drawn frame (`null` before the first one); refreshed by the monitor tick. */
  readonly lastFrameAgeS = signal<number | null>(null);
  /** Frames drawn on this connection, refreshed by the monitor tick (diagnostics only). */
  readonly framesShown = signal(0);
  /** Frames that arrived but could not be decoded (diagnostics only). */
  readonly decodeErrors = signal(0);
  /** VEZHA-26 R4v-2 (G4d): frames arrive but are uniformly black (locked or not capturable). */
  readonly blackScreen = signal(false);
  /**
   * The login form is shown while the session is not up: on the RDP path (when a sign-in is offered
   * at all), on an unknown path that got no picture, and next to a desktop picture when the user
   * opened it (or a login is under way or failed).
   */
  readonly showLogin = computed(() => {
    if (this.rdpState() === 'connected') return false;
    const path = this.viewerPath();
    if (path === 'rdp') return this.bridgeOffered();
    if (path === 'legacy') return this.bridgeOffered() && (this.loginOpen() || this.rdpState() !== 'idle');
    // unknown: offer the login once the agent stayed silent (a Windows service agent waits for it),
    // and keep it while a login is under way or has failed
    return this.frameProblem() === 'no_frame_unknown' || this.rdpState() !== 'idle';
  });
  /** The sign-in is offered beside the desktop picture and is not open yet (the button that opens it). */
  readonly canOpenLogin = computed(
    () => this.viewerPath() === 'legacy' && this.bridgeOffered() && !this.showLogin() && this.rdpState() !== 'connected',
  );
  /**
   * The canvas is hidden while its picture is not the one to look at: the bridge path before the
   * session is up, the login form over the desktop picture, and a bridge session that took over
   * from the desktop stream before its own first frame (the canvas still holds the last desktop
   * frame, which is not the session).
   */
  readonly canvasHidden = computed(() => {
    if (this.isRdp()) return this.rdpState() !== 'connected';
    if (this.rdpState() === 'connected') return !this.hasFrame();
    return this.showLogin();
  });
  /** The one short message of the persistent status region (`null` = nothing to say). */
  readonly liveState = computed<'black' | 'waiting' | null>(() => {
    if (this.blackScreen()) return 'black';
    if (
      this.connected() &&
      !this.hasFrame() &&
      this.frameProblem() === 'none' &&
      this.rdpState() !== 'connecting' &&
      this.rdpState() !== 'error' &&
      (this.viewerPath() !== 'rdp' || this.rdpState() === 'connected')
    ) {
      return 'waiting';
    }
    return null;
  });
  /** VEZHA-26 R4v: no acknowledgement / connect timeout (see {@link RdpProblem}). */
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
  /** VEZHA-26 E-VIEW: the pending re-sends of the capability probe (cleared by the answer and on destroy). */
  private probeTimers: ReturnType<typeof setTimeout>[] = [];
  /** VEZHA-26 E-VIEW-2: the deadline of the next desktop frame (see {@link DESKTOP_STALL_RECONNECT_MS}). */
  private desktopStallTimer: ReturnType<typeof setTimeout> | null = null;
  /**
   * VEZHA-26 E-VIEW-2: a raw desktop frame arrived since the last sign-in ended (a bridge that
   * ended, or a sign-in that failed here). The picture on the canvas is only live when it did: an
   * agent from before the capture restart sends none, and "Back to the screen" would show the last
   * frame frozen.
   */
  private desktopFrameSinceSignInEnded = true;
  /**
   * VEZHA-26 E-VIEW-3: when the last sign-in ended, for the wait of "Back to the screen". A MONOTONIC
   * reading (`performance.now()`, E-VIEW-4, QA F-QA-8): a wall clock that steps back (an NTP step, a
   * manual change) between the end and the click would stretch the wait by the size of the step.
   */
  private signInEndedAtMs = 0;
  /**
   * VEZHA-26 E-VIEW-4 (QA F-QA-9): the form was opened INSIDE the wait of a Back click (that ends the
   * wait, by design), so the picture on the canvas is still the stale one and the next Back, which
   * finds the state `idle` and no error, must start the wait again. Cleared when a sign-in ends.
   */
  private backWaitCancelledByForm = false;
  /** VEZHA-26 E-VIEW-3: the pending "no stream came back, ask for a new session" of a Back click that came early. */
  private backResumeTimer: ReturnType<typeof setTimeout> | null = null;
  private resizeObserver: ResizeObserver | null = null;
  private resizeTimer: ReturnType<typeof setTimeout> | null = null;

  /** VEZHA-26 R4v-2: first-frame deadline (cleared by the first drawn frame and on every outcome). */
  private firstFrameTimer: ReturnType<typeof setTimeout> | null = null;
  /** Status monitor: frame age and the black-frame sample (runs only while frames are being drawn). */
  private monitorTimer: ReturnType<typeof setInterval> | null = null;
  private framesTotal = 0;
  private frameSeq = 0;
  private sampledSeq = 0;
  private lastFrameMs = 0;
  private lastSampleMs = 0;
  private blackRun = 0;
  /** Small off-screen canvas the black test shrinks the picture into; its pixels are never kept. */
  private probeCanvas: HTMLCanvasElement | null = null;
  private destroyed = false;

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
    this.destroyed = true;
    this.stopMic();
    this.restartBanner.hide();
    this.resizeObserver?.disconnect();
    if (this.resizeTimer) clearTimeout(this.resizeTimer);
    this.password.set('');
    this.clearLoginTimers();
    this.clearProbeTimers();
    this.clearFirstFrameTimer();
    this.clearDesktopStallTimer();
    this.clearBackResumeTimer();
    this.stopMonitor();
    void this.audioCtx?.close().catch(() => undefined);
    this.wsConn?.close();
  }

  // ───────────────────── capability probe (E-VIEW) ─────────────────────

  private clearProbeTimers(): void {
    for (const t of this.probeTimers) clearTimeout(t);
    this.probeTimers = [];
  }

  /**
   * Ask the agent what its session can show: now, and again after each of {@link VNC_PROBE_RETRY_MS}
   * until the hello arrives. Asked only where the answer decides something: a server whose `os`
   * names another system than Windows is a plain screen stream whatever the agent says, and
   * an agent from before the hello gets no extra traffic.
   */
  private startProbing(): void {
    this.clearProbeTimers();
    const os = (this.server()?.os ?? '').trim();
    if (os !== '' && !this.isWindows()) return;
    this.sendInputEvent({ type: VNC_PROBE_TYPE, v: 1 });
    for (const ms of VNC_PROBE_RETRY_MS) {
      this.probeTimers.push(
        setTimeout(() => {
          if (this.destroyed) return;
          this.sendInputEvent({ type: VNC_PROBE_TYPE, v: 1 });
        }, ms),
      );
    }
  }

  /** True when `data` (a `0x03` message) is a `vnc_hello`, handled here; false for every other status. */
  private tryHello(data: ArrayBuffer): boolean {
    let status: unknown;
    try {
      status = JSON.parse(new TextDecoder().decode(new Uint8Array(data, 1)));
    } catch {
      return false;
    }
    if (status === null || typeof status !== 'object' || Array.isArray(status)) return false;
    if ((status as RdpStatus).type !== VNC_HELLO_TYPE) return false;
    this.onHello(status as RdpStatus);
    return true;
  }

  /** The agent's `vnc_hello`: its capabilities are known, the path follows from them (see `viewerPath`). */
  private onHello(status: RdpStatus): void {
    const { capture, rdp_bridge: bridge } = status;
    // a value this viewer does not know decides nothing: the viewer goes by what it knew before
    if ((capture !== 'legacy' && capture !== 'none') || (bridge !== 'available' && bridge !== 'unavailable')) return;
    this.clearProbeTimers();
    // a hello proves a bridge-era agent: a login that goes unanswered is a busy bridge, not an old agent
    this.bridgeAnswered = true;
    this.agentCaps.set({
      capture,
      rdpBridge: bridge === 'available',
      version: agentText(status.agent_version),
      os: agentText(status.os),
    });
    // a login that is under way, or a session that is up, keeps its own deadlines: a late answer to a
    // re-sent probe must not touch them
    if (this.rdpState() !== 'idle') return;
    if (this.viewerPath() === 'legacy') {
      // the desktop stream is what this session shows: it owes a picture soon
      this.frameProblem.set('none');
      this.armFirstFrameWatchdog(LEGACY_FIRST_FRAME_TIMEOUT_MS);
    } else {
      // the bridge path needs no picture before its login (`rdp_connected` arms its own deadline)
      this.clearFirstFrameTimer();
      this.frameProblem.set('none');
    }
  }

  /** "Sign in with a Windows account" beside the desktop picture: open the form. */
  openLogin(): void {
    // the form ends a pending Back wait (it is the form that is shown now); remember it (QA F-QA-9)
    if (this.backResumeTimer) {
      this.clearBackResumeTimer();
      this.backWaitCancelledByForm = true;
    }
    this.loginOpen.set(true);
  }

  /** Back from the form to the desktop picture (only possible while no login is under way). */
  closeLogin(): void {
    if (this.rdpState() === 'connecting') return;
    const afterFailure = this.rdpState() === 'error';
    const resumeWaitOwed = afterFailure || this.backWaitCancelledByForm;
    this.backWaitCancelledByForm = false;
    this.loginOpen.set(false);
    this.rdpError.set('');
    this.rdpProblem.set('none');
    if (afterFailure) this.rdpState.set('idle');
    // VEZHA-26 E-VIEW-2 (QA F3): a sign-in took the session over and stopped its desktop stream;
    // the agent starts it again when the bridge ends. An agent that does not (one from before that
    // fix) leaves the canvas holding the last frame of the stream, which is not a live picture:
    // ask for a new session instead of showing it, and the stall watch (below) guards the rest.
    if (resumeWaitOwed && this.viewerPath() === 'legacy' && this.bridgeOffered() && !this.desktopFrameSinceSignInEnded) {
      // E-VIEW-3 (QA F-QA-5): the restarted loop's first frame follows the error by about half a
      // second; a click inside that time waits for it, a click later asks at once
      const wait = BACK_RESUME_WAIT_MS - (performance.now() - this.signInEndedAtMs);
      if (wait <= 0) {
        this.wsConn?.reconnectNow();
        return;
      }
      this.clearBackResumeTimer();
      this.backResumeTimer = setTimeout(() => {
        this.backResumeTimer = null;
        // a frame, a new sign-in, a new connection or a destroyed view since: nothing to ask for.
        // The form opened again is not a case here: `openLogin` cancels this timer (QA F-QA-9), so
        // a timer that fires has the form closed (E-VIEW-5: the dead `loginOpen()` guard is gone)
        if (this.destroyed || this.desktopFrameSinceSignInEnded || this.rdpState() !== 'idle') return;
        this.wsConn?.reconnectNow();
      }, wait);
    }
  }

  private clearBackResumeTimer(): void {
    if (this.backResumeTimer) clearTimeout(this.backResumeTimer);
    this.backResumeTimer = null;
  }

  /**
   * A sign-in ended (the agent's `rdp_error`, or the viewer's own deadline): a raw frame must follow
   * for the picture to be live, and "Back to the screen" is judged against this moment.
   */
  private markSignInEnded(): void {
    this.clearBackResumeTimer();
    this.desktopFrameSinceSignInEnded = false;
    this.signInEndedAtMs = performance.now();
    this.backWaitCancelledByForm = false;
  }

  // ───────────────────── the desktop stream goes silent (E-VIEW-2) ─────────────────────

  private clearDesktopStallTimer(): void {
    if (this.desktopStallTimer) clearTimeout(this.desktopStallTimer);
    this.desktopStallTimer = null;
  }

  /** The agent said it streams the desktop and nothing has taken the picture over: raw frames are owed. */
  private expectsDesktopFrames(): boolean {
    return (
      !this.destroyed &&
      this.connected() &&
      this.agentCaps()?.capture === 'legacy' &&
      this.rdpState() !== 'connecting' &&
      this.rdpState() !== 'connected'
    );
  }

  /**
   * Reconnect when no frame arrives for {@link DESKTOP_STALL_RECONNECT_MS} on a desktop stream the
   * agent said it has (re-armed by every drawn frame). A stream that never started has its own
   * notice ({@link armFirstFrameWatchdog}); this one is for a stream that WAS alive and went
   * silent, which the socket's own watchdog cannot see because the agent's heartbeat feeds it.
   */
  private armDesktopStallWatch(): void {
    this.clearDesktopStallTimer();
    if (!this.expectsDesktopFrames()) return;
    this.desktopStallTimer = setTimeout(() => {
      this.desktopStallTimer = null;
      if (!this.expectsDesktopFrames()) return;
      this.wsConn?.reconnectNow();
    }, DESKTOP_STALL_RECONNECT_MS);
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
    // a login is under way: the login deadlines take over from the picture watchdog, and a new
    // session starts with no picture (QA R4v-2: a second login on the same socket after a session
    // that had drawn frames must get its own "no picture" deadline and black test)
    this.resetFrameWatch();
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
    this.clearFirstFrameTimer();
    this.markSignInEnded();
    this.rdpProblem.set(problem);
    this.rdpError.set('');
    this.rdpState.set('error');
  }

  // ───────────────────── picture watchdog and monitor (R4v-2) ─────────────────────

  private clearFirstFrameTimer(): void {
    if (this.firstFrameTimer) clearTimeout(this.firstFrameTimer);
    this.firstFrameTimer = null;
  }

  /**
   * Say so when no picture arrives in `ms` (G4b): re-arming replaces the previous deadline, and a
   * connection that already drew a frame needs none. What the message says depends on the path at
   * the moment it fires (a path detected meanwhile changes it).
   */
  private armFirstFrameWatchdog(ms: number): void {
    this.clearFirstFrameTimer();
    if (this.hasFrame()) return;
    this.firstFrameTimer = setTimeout(() => {
      this.firstFrameTimer = null;
      const path = this.viewerPath();
      // a bridge session that took over from the desktop stream is judged as a bridge session
      const bridge = path === 'rdp' || this.rdpState() === 'connected';
      this.frameProblem.set(bridge ? 'no_frame_rdp' : path === 'legacy' ? 'no_frame_legacy' : 'no_frame_unknown');
    }, ms);
  }

  /** A new socket connection is a new agent-side session: forget what the last one showed. */
  private resetFrameWatch(): void {
    this.clearFirstFrameTimer();
    this.clearDesktopStallTimer();
    this.clearBackResumeTimer(); // a new sign-in or a new session ends a pending Back wait
    this.stopMonitor();
    this.frameProblem.set('none');
    this.hasFrame.set(false);
    this.lastFrameAgeS.set(null);
    this.framesShown.set(0);
    this.framesTotal = 0;
    this.blackRun = 0;
    this.blackScreen.set(false);
  }

  private stopMonitor(): void {
    if (this.monitorTimer) clearInterval(this.monitorTimer);
    this.monitorTimer = null;
  }

  private startMonitor(): void {
    if (this.monitorTimer) return;
    this.monitorTimer = setInterval(() => this.monitorTick(), VNC_MONITOR_TICK_MS);
  }

  /** A frame was decoded and drawn on the canvas. */
  private onFrameDrawn(): void {
    if (this.destroyed) return; // an image that finished decoding after the view was gone
    const now = Date.now();
    this.framesTotal += 1;
    this.frameSeq += 1;
    this.lastFrameMs = now;
    // a frame arrived on a desktop stream the agent said it has: the next one is due (E-VIEW-2)
    this.armDesktopStallWatch();
    if (!this.hasFrame()) {
      this.hasFrame.set(true);
      this.lastFrameAgeS.set(0);
      this.lastSampleMs = now; // the first sample is one interval after the first frame
      this.clearFirstFrameTimer();
      this.frameProblem.set('none'); // a late picture wins over the notice
      this.startMonitor();
    }
  }

  private monitorTick(): void {
    const now = Date.now();
    this.lastFrameAgeS.set(Math.max(0, Math.floor((now - this.lastFrameMs) / 1000)));
    this.framesShown.set(this.framesTotal);
    // only a frame newer than the last sample is judged: a stalled stream says nothing about the colour
    if (now - this.lastSampleMs < BLACK_SAMPLE_INTERVAL_MS || this.frameSeq === this.sampledSeq) return;
    this.lastSampleMs = now;
    this.sampledSeq = this.frameSeq;
    const pixels = this.sampleFramePixels();
    if (!pixels) return;
    if (frameLooksBlack(pixels)) {
      this.blackRun += 1;
      if (this.blackRun >= BLACK_SAMPLES_FOR_HINT) this.blackScreen.set(true);
    } else {
      this.blackRun = 0;
      this.blackScreen.set(false);
    }
  }

  /**
   * The canvas shrunk to a 32x32 RGBA block for the black test (a cheap luminance sample, G4d),
   * or `null` when it cannot be read. The pixels are only measured: never stored, drawn
   * elsewhere or sent. Public so a spec can feed the monitor known pixels.
   */
  sampleFramePixels(): Uint8ClampedArray | null {
    const canvas = this.vncCanvas()?.nativeElement;
    if (!canvas || canvas.width === 0 || canvas.height === 0) return null;
    try {
      if (!this.probeCanvas) {
        this.probeCanvas = document.createElement('canvas');
        this.probeCanvas.width = BLACK_SAMPLE_SIDE;
        this.probeCanvas.height = BLACK_SAMPLE_SIDE;
      }
      const ctx = this.probeCanvas.getContext('2d', { willReadFrequently: true });
      if (!ctx) return null;
      // Keep the default smoothing quality ("low"): measured in a Chromium build, a 1920x1080 / 3840x2160
      // canvas shrinks to 32x32 in about 2 ms, "medium" / "high" take 10 / 40 ms and block the main thread.
      ctx.drawImage(canvas, 0, 0, BLACK_SAMPLE_SIDE, BLACK_SAMPLE_SIDE);
      return ctx.getImageData(0, 0, BLACK_SAMPLE_SIDE, BLACK_SAMPLE_SIDE).data;
    } catch {
      return null;
    }
  }

  /** "Reconnect" of the no-picture notice: a fresh tunnel session (the login form returns after it). */
  reconnect(): void {
    this.wsConn?.reconnectNow();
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
    // QA R4v-2: the open is deferred by a 0 ms timer; a view destroyed before it fired must not open a
    // reconnecting socket that nothing will ever close
    if (this.destroyed) return;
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
          this.resetFrameWatch();
        },
        // VEZHA-147: the agent stopped the capture: the session is over for
        // good (no reconnect). The view shows the disconnected state.
        onSessionEnded: () => {
          this.restartBanner.hide();
          this.connected.set(false);
          this.awaitingFrame.set(false);
          this.resetFrameWatch();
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
        // R4v-2 (G4c): only a server known to use the legacy stream gets the short
        // threshold; an unknown `os` may be a bridge agent that is silent until the login.
        staleThresholdMs: this.viewerPath() === 'legacy' ? 15_000 : 120_000,
        // The default 10 s "no first byte" reconnect would cut a bridge agent that waits
        // for the login (it sends nothing until then) in a loop, so the viewer's own
        // first-frame watchdog (R4v-2) explains the silence instead. A legacy agent
        // sends frames from the first second and keeps the default.
        ...(this.viewerPath() === 'legacy' ? {} : { firstByteTimeoutMs: 0 }),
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
          // a new agent-side session has no sign-in behind it (E-VIEW-2)
          this.desktopFrameSinceSignInEnded = true;
          // After a reconnect the agent has a fresh session and the password
          // is gone (not kept past the login frame, VEZHA-26 R4v): show the
          // login form again with the user name filled in.
          const st = this.rdpState();
          if (st === 'connected' || st === 'connecting') {
            this.clearLoginTimers();
            this.rdpState.set('idle');
            this.reloginNeeded.set(true);
          }
          // R4v-2: a new tunnel session has shown no picture yet. The legacy stream and an unknown
          // server must paint one soon; a bridge session only after its login (armed on
          // `rdp_connected`). A reconnect that follows a notice keeps it (there is still no
          // picture, and a silent agent makes the connection reconnect every few seconds: the
          // notice must not flicker away and come back): the first frame clears it.
          const unanswered = this.viewerPath() !== 'rdp' && !this.hasFrame() ? this.frameProblem() : 'none';
          this.resetFrameWatch();
          // E-VIEW: ask the agent what it can show (answered by a `vnc_hello`, see `onHello`)
          this.startProbing();
          if (this.viewerPath() === 'rdp') return;
          if (unanswered !== 'none') this.frameProblem.set(unanswered);
          else this.armFirstFrameWatchdog(LEGACY_FIRST_FRAME_TIMEOUT_MS);
        },
        onReconnecting: () => {
          this.connected.set(false);
          // no socket, no picture expected: the message must not blame the agent for the outage
          this.clearFirstFrameTimer();
          this.clearDesktopStallTimer();
        },
        onMessage: (ev) => this.onSocketMessage(ev.data as ArrayBuffer),
      },
    );
  }

  private onSocketMessage(data: ArrayBuffer): void {
    if (!data || data.byteLength === 0) return;
    const tag = new Uint8Array(data, 0, 1)[0];
    // the agent's hello comes first on every path: it is not a picture and not a login answer, and
    // on an `unknown` path it must not be taken for the first message of a bridge
    if (tag === TAG_STATUS && this.tryHello(data)) return;
    if (this.viewerPath() === 'unknown') {
      // G4c: the server did not report its `os`: the first message decides the path
      if (tag === LEGACY_JPEG_BYTE) this.detectedPath.set('legacy');
      else if (tag === TAG_FRAME || tag === TAG_AUDIO || tag === TAG_STATUS) this.detectedPath.set('rdp');
      else return; // not a message of either protocol: it decides nothing
      this.onPathDetected();
    }
    if (tag === LEGACY_JPEG_BYTE && this.viewerPath() === 'rdp' && !this.agentCaps() && this.rdpState() !== 'connected') {
      // E-VIEW: raw frames from an agent whose server is Windows and that sent no hello. It is the
      // agent of a user session (its capture loop streams the console, its bridge waits for a
      // login), or one from before the bridge: either way there is a desktop to show, not an
      // error. The version decides only whether the sign-in is offered next to it.
      this.onConsoleFrames();
    }
    if (this.viewerPath() === 'legacy') {
      if (this.bridgeOffered()) {
        this.onDesktopOrBridgeMessage(tag, data);
        return;
      }
      this.awaitingFrame.set(false);
      this.drawJpeg(data);
      return;
    }
    this.onBridgeMessage(tag, data);
  }

  /**
   * One message on a `legacy` path that also offers the bridge: raw frames are the desktop, tagged
   * messages are the bridge session that took over (after a sign-in the agent stops its capture
   * loop and speaks the bridge protocol on the same socket).
   */
  private onDesktopOrBridgeMessage(tag: number, data: ArrayBuffer): void {
    if (tag === LEGACY_JPEG_BYTE) {
      // a bridge session owns the picture: a frame that was still in flight is stale
      if (this.rdpState() === 'connected') return;
      this.desktopFrameSinceSignInEnded = true;
      this.clearBackResumeTimer(); // the restarted stream arrived: the wait of an early Back is over
      this.awaitingFrame.set(false);
      this.drawJpeg(data);
      return;
    }
    this.onBridgeMessage(tag, data);
  }

  /** The agent streams raw frames to a server the path took for a bridge-only one: switch to the desktop. */
  private onConsoleFrames(): void {
    const loginUnderWay = this.rdpState() === 'connecting';
    this.detectedPath.set('legacy');
    this.frameProblem.set('none');
    if (loginUnderWay) {
      // the agent ignored the sign-in (it never answers one it does not know): say so beside the
      // picture instead of leaving the spinner
      this.failLogin(this.bridgeAnswered ? 'no_ack_retry' : 'no_ack');
    }
  }

  private onBridgeMessage(tag: number, data: ArrayBuffer): void {
    if (tag === LEGACY_JPEG_BYTE) return; // the hello says this agent streams no desktop: not drawn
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
   * The first message of an agent whose server has no `os` told the path (G4c). A bridge agent
   * needs no picture before its login, so the picture deadline is dropped (`rdp_connected` arms
   * its own); a login that was sent while the path was unknown is over if the agent turned out
   * to speak the legacy stream (it never answers `rdp_login`), and its frames are drawn.
   */
  private onPathDetected(): void {
    if (this.detectedPath() === 'rdp') {
      this.clearFirstFrameTimer();
      this.frameProblem.set('none');
      return;
    }
    this.clearLoginTimers();
    this.rdpProblem.set('none');
    this.rdpError.set('');
    this.rdpState.set('idle');
    // QA R4v-2: a login clears the picture deadline; the legacy stream that answered it still owes a
    // picture (frames that never decode would otherwise leave "waiting" on screen for ever)
    this.armFirstFrameWatchdog(LEGACY_FIRST_FRAME_TIMEOUT_MS);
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
        // E-VIEW: a bridge session that took over from the desktop stream starts a new picture: the
        // canvas still holds the last desktop frame, the frame counters and the black test belong to
        // the stream that ended
        if (this.viewerPath() === 'legacy') {
          this.resetFrameWatch();
          this.loginOpen.set(false);
        }
        // G4b: connected is not painted: the first frame is due soon
        this.armFirstFrameWatchdog(RDP_FIRST_FRAME_TIMEOUT_MS);
        this.watchResize();
        setTimeout(() => this.vncCanvas()?.nativeElement.focus(), 0);
        break;
      case 'rdp_error':
        // Wrong password etc.: show the reason (as text) and ask again; never re-send.
        this.clearLoginTimers();
        this.clearFirstFrameTimer();
        this.frameProblem.set('none');
        // E-VIEW-2: the bridge ended; a raw frame must follow it for the picture to be live
        this.markSignInEnded();
        // QA R4v-2: the session is over: its black hint must not stay beside the login form
        this.blackRun = 0;
        this.blackScreen.set(false);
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
      this.onFrameDrawn();
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      this.decodeErrors.update((n) => n + 1);
    };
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
