import { createHash } from 'node:crypto';
import { rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test as base, expect, Page } from '@playwright/test';
import { startMockAgent, MockAgentHandle, RdpLogEntry } from '../fixtures/mock-agent';
import {
  ApiClient,
  StorageState,
  TestUser,
  createCluster,
  createPlatformAdmin,
  generateOtp,
  issueLicense,
  newTestUser,
  signIn,
  waitForServer,
} from '../fixtures/stack';

/**
 * The Windows remote-desktop viewer (`features/vnc`) against a SIMULATED Windows agent
 * (`mock-agent --rdp-sim`, VEZHA-26 R3): the real SPA, the real backend (WebSocket relay, gRPC
 * agent stream, licence gate, audit), a real Keycloak sign-in, and a mock agent that speaks the
 * RDP bridge's in-band protocol (rust-backend/crates/mock-agent/src/rdp_inband.rs). It proves the
 * viewer, the relay and the byte protocol end to end. It does NOT prove anything about RDP
 * itself, NLA against a real Windows host, audio devices or the registry flip: those are the
 * owner's runbook (VEZHA-26 R0-R11).
 *
 * Chromium only: the microphone test needs Chromium's fake media device, and every project that
 * uses it is Chromium (desktop-1920, laptop-1440, phone-pixel5); the WebKit projects skip.
 * The tests of a project share one user, cluster, licence and agent, so they run serially.
 *
 * Secrets (README "Artifacts are sensitive"): the user's password is random per user and exists
 * only in this worker's memory and in the untraced sign-in browser (`signIn`); the specs' pages
 * start from the resulting storage state, so no `fill` of a password and no Keycloak login POST is
 * ever in a trace. Seeding goes through Node's fetch, not through a Playwright context.
 */

/**
 * The storage state of the signed-in user. Playwright reads the `storageState` option when a
 * test's auto fixtures start, BEFORE `beforeAll` has made the user, and again, by reference,
 * when each context is created; so the fixture hands out ONE object whose contents are replaced in
 * place by `signInOnce` (in `beforeAll`). The sign-in happens once per project and run: when the
 * access cookie expires during a long run the SPA refreshes it itself (`/api/auth/refresh-cookie`,
 * from the refresh cookie in the same state), exactly as for a user whose tab stays open. An
 * earlier version signed in again whenever the state was 2 minutes old; under load that sign-in
 * itself took more than a test's whole 60 s budget (r1 of the QA-fix run), so it was dropped.
 */
let user: TestUser;
const liveState: StorageState = { cookies: [], origins: [] };

async function signInOnce(): Promise<StorageState> {
  const fresh = await signIn(user);
  liveState.cookies.splice(0, liveState.cookies.length, ...fresh.cookies);
  liveState.origins.splice(0, liveState.origins.length, ...fresh.origins);
  return liveState;
}

const test = base.extend({
  // the option's type is a path or this object shape
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  storageState: async ({}, use) => use(liveState as any),
});

test.use({
  launchOptions: {
    args: ['--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream'],
  },
  permissions: ['microphone'],
});

test.describe('Windows viewer against the mock RDP agent', () => {
  test.describe.configure({ mode: 'serial' });
  test.skip(
    ({ browserName }) => browserName !== 'chromium',
    'Chromium only (fake media device flags)',
  );

  let api: ApiClient;
  let clusterId: string;
  let win: MockAgentHandle;
  let winId: string;
  let legacy: MockAgentHandle;
  let legacyId: string;
  let interactive: MockAgentHandle;
  let interactiveId: string;
  let interactiveNoHello: MockAgentHandle;
  let interactiveNoHelloId: string;
  let interactiveNoResume: MockAgentHandle;
  let interactiveNoResumeId: string;
  const logs: string[] = [];

  test.beforeAll(async ({}, testInfo) => {
    test.setTimeout(180_000);
    user = newTestUser(testInfo.project.name.replace(/[^a-z0-9]/gi, ''));
    await createPlatformAdmin(user);
    // the password and the session cookies exist only here and in the untraced sign-in browser
    api = new ApiClient(await signInOnce());
    clusterId = await createCluster(api, `r3-${user.username}`);

    const start = async (
      name: string,
      mode: 'service' | 'legacy' | 'interactive' | 'interactive-no-hello' | 'interactive-no-resume',
    ) => {
      const rdpLog = join(tmpdir(), `r3-${user.username}-${name}.jsonl`);
      logs.push(rdpLog);
      const agent = await startMockAgent({
        clusterId,
        otp: await generateOtp(api, clusterId),
        hostname: `${name}-${user.username}`,
        rdpSim: mode === 'service',
        rdpLegacy: mode === 'legacy',
        rdpInteractive: mode === 'interactive' || mode === 'interactive-no-hello' || mode === 'interactive-no-resume',
        rdpNoHello: mode === 'interactive-no-hello',
        rdpNoResume: mode === 'interactive-no-resume',
        rdpLog,
      });
      expect(agent.serverId, 'the join returned a server id').toMatch(/^[0-9a-f-]{36}$/);
      const row = await waitForServer(api, clusterId, agent.serverId);
      expect(row.os, 'the viewer enters Windows mode on this OS').toMatch(/win/i);
      await issueLicense(api, agent.serverId);
      return agent;
    };
    win = await start('win', 'service');
    winId = win.serverId;
    legacy = await start('legacy', 'legacy');
    legacyId = legacy.serverId;
    interactive = await start('interactive', 'interactive');
    interactiveId = interactive.serverId;
    interactiveNoHello = await start('interactive-nohello', 'interactive-no-hello');
    interactiveNoHelloId = interactiveNoHello.serverId;
    interactiveNoResume = await start('interactive-noresume', 'interactive-no-resume');
    interactiveNoResumeId = interactiveNoResume.serverId;
  });

  test.afterAll(async () => {
    await win?.stop();
    await legacy?.stop();
    await interactive?.stop();
    await interactiveNoHello?.stop();
    await interactiveNoResume?.stop();
    for (const f of logs) rmSync(f, { force: true });
  });

  // ───────────────────────── helpers ─────────────────────────

  /** What the page has done with audio and sockets, recorded from before the SPA boots. */
  async function instrument(page: Page): Promise<void> {
    await page.addInitScript(() => {
      const w = window as unknown as Record<string, any>;
      w['__audio'] = { created: 0, starts: 0, seconds: 0, rates: [], channels: [] };
      const Ctx = (w['AudioContext'] || w['webkitAudioContext']) as typeof AudioContext | undefined;
      if (Ctx) {
        const create = Ctx.prototype.createBuffer;
        Ctx.prototype.createBuffer = function (ch: number, len: number, rate: number) {
          const a = w['__audio'];
          a.created++;
          a.seconds += len / rate;
          if (!a.rates.includes(rate)) a.rates.push(rate);
          if (!a.channels.includes(ch)) a.channels.push(ch);
          return create.call(this, ch, len, rate);
        };
        const start = AudioBufferSourceNode.prototype.start;
        AudioBufferSourceNode.prototype.start = function (...args: [number?, number?, number?]) {
          w['__audio'].starts++;
          return start.apply(this, args);
        };
      }
      // every image the viewer paints on its canvas: [width, height] (an event log, not a state)
      w['__draws'] = [] as number[][];
      const draw = CanvasRenderingContext2D.prototype.drawImage;
      CanvasRenderingContext2D.prototype.drawImage = function (this: CanvasRenderingContext2D, ...args: any[]) {
        const img = args[0] as { width?: number; height?: number } | undefined;
        w['__draws'].push([img?.width ?? 0, img?.height ?? 0]);
        return (draw as (...a: any[]) => void).apply(this, args);
      } as typeof CanvasRenderingContext2D.prototype.drawImage;
      w['__sockets'] = [];
      // every agent status message the viewer received (tag 0x03 frames, parsed): what the agent
      // told the viewer, to compare with what the viewer then showed and used
      w['__status'] = [] as unknown[];
      w['WebSocket'] = new Proxy(w['WebSocket'], {
        construct(target, args) {
          const s = new target(...(args as [string, string?]));
          w['__sockets'].push(s);
          s.addEventListener('message', (ev: MessageEvent) => {
            if (!(ev.data instanceof ArrayBuffer)) return;
            const bytes = new Uint8Array(ev.data);
            if (bytes[0] !== 3) return;
            try {
              w['__status'].push(JSON.parse(new TextDecoder().decode(bytes.subarray(1))));
            } catch {
              /* a malformed status: the viewer ignores it, so does this log */
            }
          });
          return s;
        },
      });
    });
  }

  const viewerUrl = (serverId: string) => `/clusters/${clusterId}/servers/${serverId}/vnc`;

  /**
   * Open the viewer of a server (the page starts signed in from the storage state, see the
   * `storageState` fixture) and wait for the Windows login form.
   */
  async function openViewer(page: Page, serverId: string): Promise<void> {
    await instrument(page);
    await page.goto(viewerUrl(serverId));
    await expect(page.locator('form.rdp-login'), 'Windows login form').toBeVisible();
  }

  /** The agent statuses received by the page so far (`instrument`). */
  async function statuses(page: Page): Promise<Array<Record<string, unknown>>> {
    return page.evaluate(() => (window as any).__status as Array<Record<string, unknown>>);
  }

  /** The `rdp_connected` message the page received, once it has. */
  async function connectedStatus(page: Page): Promise<{ width: number; height: number }> {
    await expect
      .poll(async () => (await statuses(page)).some((s) => s['type'] === 'rdp_connected'), {
        message: 'the agent said rdp_connected',
      })
      .toBe(true);
    const s = (await statuses(page)).filter((x) => x['type'] === 'rdp_connected').at(-1)!;
    return { width: s['width'] as number, height: s['height'] as number };
  }

  async function fillLogin(page: Page, username: string, password: string): Promise<void> {
    await page.locator('form.rdp-login input[name="username"]').fill(username);
    await page.locator('form.rdp-login input[name="password"]').fill(password);
  }

  async function submitLogin(page: Page): Promise<void> {
    const button = page.locator('form.rdp-login button[type="submit"]');
    await expect(button, 'Connect enabled: the socket is open').toBeEnabled();
    await button.click();
  }

  /** The size the viewer asks for: what `targetSize()` computes from the card and the window. */
  async function wantedSize(page: Page): Promise<{ width: number; height: number }> {
    return page.evaluate(() => {
      const card = document.querySelector('nz-card.vnc-card') as HTMLElement | null;
      return {
        width: Math.max(640, Math.floor(card?.clientWidth || 1280)),
        height: Math.max(480, Math.floor(window.innerHeight - 200)),
      };
    });
  }

  interface CanvasState {
    w: number;
    h: number;
    bg: number[];
    seq: number;
  }

  /** Width, height, the background at the centre, and the sequence number read from the top row. */
  async function canvas(page: Page): Promise<CanvasState> {
    return page.evaluate(() => {
      const c = document.querySelector('canvas.vnc-canvas') as HTMLCanvasElement;
      const ctx = c.getContext('2d') as CanvasRenderingContext2D;
      const px = (x: number, y: number) => Array.from(ctx.getImageData(x, y, 1, 1).data);
      let seq = 0;
      for (let i = 0; i < 16; i++) if (px(i * 8 + 4, 4)[0] > 128) seq |= 1 << i;
      return {
        w: c.width,
        h: c.height,
        bg: px(Math.floor(c.width / 2), Math.floor(c.height / 2)),
        seq,
      };
    });
  }

  // the background colour of the scene n (rdp_inband.rs SCENE_RGB): the frames are colour JPEGs,
  // so the browser's colour path runs; the red channel alone is 60, 110, 160, 210 as before
  const SCENE_RGB = [
    [60, 100, 150],
    [110, 160, 80],
    [160, 80, 120],
    [210, 170, 60],
  ];
  const SCENE = SCENE_RGB.map((c) => c[0]);
  const near = (got: number, want: number) => Math.abs(got - want) <= 4;
  /** The pixel is the scene's colour in all three channels (chroma survives the decoder). */
  const isScene = (px: number[], n: number) =>
    near(px[0], SCENE_RGB[n][0]) &&
    Math.abs(px[1] - SCENE_RGB[n][1]) <= 8 &&
    Math.abs(px[2] - SCENE_RGB[n][2]) <= 8;

  async function expectDesktop(page: Page, w: number, h: number, scene: number): Promise<void> {
    await expect
      .poll(async () => {
        const c = await canvas(page);
        return `${c.w}x${c.h} bg ${isScene(c.bg, scene) ? 'scene' + scene : c.bg.join(',')}`;
      }, { message: `desktop ${w}x${h} drawn, scene ${scene}` })
      .toBe(`${w}x${h} bg scene${scene}`);
  }

  async function connect(page: Page, username = 'alice', password = 'Windows-pw-1'): Promise<void> {
    await fillLogin(page, username, password);
    await submitLogin(page);
    await expect(page.locator('.rdp-toolbar'), 'toolbar: rdp_connected').toBeVisible();
    await expect(page.locator('canvas.vnc-canvas')).not.toHaveClass(/vnc-hidden/);
  }

  const even = (n: number) => Math.min(4096, n) & ~1;
  const sha = (s: string) => createHash('sha256').update(s).digest('hex');

  /** The log entries this test produced (the file is shared by the serial tests). */
  function logFrom(agent: MockAgentHandle, base: number) {
    return (kind?: string): RdpLogEntry[] =>
      agent
        .readLog()
        .slice(base)
        .filter((e) => !kind || e.kind === kind);
  }

  let base = 0;
  test.beforeEach(() => {
    base = win.readLog().length;
  });
  const winLog = (kind?: string) => logFrom(win, base)(kind);

  // ───────────────────────── tests ─────────────────────────

  test('a Windows server shows the login form, not the screen, until the user logs in', async ({
    page,
  }) => {
    await openViewer(page, winId);
    await expect(page.locator('canvas.vnc-canvas')).toHaveClass(/vnc-hidden/);
    await expect(page.locator('.rdp-toolbar')).toHaveCount(0);
    const button = page.locator('form.rdp-login button[type="submit"]');
    await expect(button, 'no user name: Connect is disabled').toBeDisabled();
    await page.locator('form.rdp-login input[name="username"]').fill('alice');
    await expect(button).toBeEnabled();
    expect(winLog('rdp_login'), 'nothing is sent before the user submits').toHaveLength(0);
  });

  test('login sends rdp_login with the credentials and the window size, and the desktop appears', async ({
    page,
  }) => {
    await openViewer(page, winId);
    const password = 'Windows-pw-1';
    await fillLogin(page, 'CORP-alice', password);
    const wanted = await wantedSize(page);
    await submitLogin(page);
    await expect(page.locator('.rdp-toolbar')).toBeVisible();

    const logins = winLog('rdp_login');
    expect(logins).toHaveLength(1);
    expect(logins[0].username).toBe('CORP-alice');
    expect(logins[0].password_sha256, 'the password arrived intact').toBe(sha(password));
    expect(logins[0].req_width).toBe(wanted.width);
    expect(logins[0].req_height).toBe(wanted.height);

    // the frame is decoded by the browser's real JPEG decoder and painted at the logged-in size
    await expectDesktop(page, even(wanted.width), even(wanted.height), 0);
    const c = await canvas(page);
    // the login frame is number 0; a layout resize right after connect (the card changes width
    // once the form is replaced by the toolbar) may already have sent number 1
    expect(c.seq, 'a frame of the first session').toBeLessThanOrEqual(1);

    // The dimensions the agent announced (`rdp_connected`) are the ones the viewer uses: the
    // canvas is that wide and that high, width and height not swapped, and the click mapping
    // (see the input test) scales by them. Only the Rust tests pinned the message before.
    const conn = await connectedStatus(page);
    expect(
      { width: conn.width, height: conn.height },
      'rdp_connected carries the size that was asked for (made even), width first',
    ).toEqual({ width: even(wanted.width), height: even(wanted.height) });
    expect(wanted.width, 'the test only tells a swap from the real thing when the sides differ').not.toBe(
      wanted.height,
    );
    expect({ width: c.w, height: c.h }, 'the canvas has the announced size').toEqual({
      width: conn.width,
      height: conn.height,
    });
    expect(winLog('rdp_login')[0].server_width, 'the simulator chose the same').toBe(conn.width);
    expect(winLog('rdp_login')[0].server_height).toBe(conn.height);
  });

  test('a server that gives a smaller desktop than asked: the viewer follows the announced size', async ({
    page,
  }) => {
    await openViewer(page, winId);
    await fillLogin(page, 'capped', 'x');
    const wanted = await wantedSize(page);
    await submitLogin(page);
    await expect(page.locator('.rdp-toolbar')).toBeVisible();
    // the simulated host caps the desktop at 1280x720 (rdp_inband.rs scenario `capped`)
    const want = { width: Math.min(even(wanted.width), 1280), height: Math.min(even(wanted.height), 720) };
    const conn = await connectedStatus(page);
    expect({ width: conn.width, height: conn.height }, 'rdp_connected: the server size').toEqual(want);
    await expectDesktop(page, want.width, want.height, 0);
    const c = await canvas(page);
    expect({ width: c.w, height: c.h }, 'the canvas follows the announced size, not the request').toEqual(want);
    // input is mapped by that size: a click in the middle of the canvas lands in the middle of
    // the desktop the server gave
    const target = page.locator('canvas.vnc-canvas');
    const box = (await target.boundingBox())!;
    // relative to the element and taken at click time (after Playwright's stability wait), not
    // an absolute position that a layout change between the two calls would move
    await target.click({ position: { x: box.width / 2, y: box.height / 2 } });
    await expect.poll(() => winLog('mousedown').length).toBe(1);
    const down = winLog('mousedown')[0];
    expect(Math.abs((down.x as number) - want.width / 2)).toBeLessThanOrEqual(3);
    expect(Math.abs((down.y as number) - want.height / 2)).toBeLessThanOrEqual(3);
  });

  test('a wrong password shows the reason, asks again, and a retry connects', async ({ page }) => {
    await openViewer(page, winId);
    await fillLogin(page, 'alice', 'wrong-password');
    await submitLogin(page);
    const error = page.locator('form.rdp-login .rdp-error');
    await expect(error).toContainText('Login failed');
    await expect(error).toContainText('incorrect');
    // the form is back: the user name is kept, the password is not, the canvas stays hidden
    await expect(page.locator('form.rdp-login input[name="username"]')).toHaveValue('alice');
    await expect(page.locator('form.rdp-login input[name="password"]')).toHaveValue('');
    await expect(page.locator('canvas.vnc-canvas')).toHaveClass(/vnc-hidden/);
    // never re-sent on its own
    await page.waitForTimeout(1500);
    expect(winLog('rdp_login')).toHaveLength(1);
    // a retry with a good password: connects, and the error is gone
    await fillLogin(page, 'alice', 'right-password');
    await submitLogin(page);
    await expect(page.locator('.rdp-toolbar')).toBeVisible();
    expect(winLog('rdp_login')).toHaveLength(2);
    expect(winLog('rdp_login')[1].password_sha256).toBe(sha('right-password'));
  });

  for (const [user_, text] of [
    ['nlafail', 'CredSSP (Network Level Authentication)'],
    ['hostoff', 'Remote Desktop is disabled on this host'],
    ['timeout', 'Timed out connecting to the Remote Desktop service'],
  ] as const) {
    test(`the failure "${user_}" is shown to the user as the agent worded it`, async ({ page }) => {
      await openViewer(page, winId);
      await fillLogin(page, user_, 'x');
      await submitLogin(page);
      await expect(page.locator('form.rdp-login .rdp-error')).toContainText(text);
      await expect(page.locator('.rdp-toolbar')).toHaveCount(0);
    });
  }

  test('a slow host keeps the form in its connecting state until the desktop is up', async ({
    page,
  }) => {
    await openViewer(page, winId);
    await fillLogin(page, 'slowhost', 'x');
    await submitLogin(page);
    const button = page.locator('form.rdp-login button[type="submit"]');
    await expect(button, 'connecting: the button is disabled and loading').toBeDisabled();
    await expect(page.locator('.rdp-toolbar'), 'not connected yet').toHaveCount(0);
    await expect(page.locator('.rdp-toolbar'), 'connected after the delay').toBeVisible({
      timeout: 15_000,
    });
  });

  test('resizing the window sends a resize and the desktop is redrawn at the new size', async ({
    page,
  }) => {
    await openViewer(page, winId);
    await connect(page);
    const first = await wantedSize(page);
    await expectDesktop(page, even(first.width), even(first.height), 0);

    await page.setViewportSize({ width: 1200, height: 800 });
    // debounced 400 ms, then one message; poll until the log has the size the page now wants
    await expect
      .poll(async () => {
        const want = await wantedSize(page);
        const last = winLog('resize').at(-1);
        return last ? `${last.req_width}x${last.req_height}==${want.width}x${want.height}` : 'none';
      }, { message: 'resize message with the current size' })
      .toMatch(/^(\d+)x(\d+)==\1x\2$/);
    const sizes = winLog('resize');
    expect(sizes.length, 'the 400 ms debounce collapses a burst into few messages').toBeLessThanOrEqual(3);
    const now = await wantedSize(page);
    const last = sizes.at(-1)!;
    expect(last.applied).toBe(true);
    await expectDesktop(page, even(now.width), even(now.height), 0);
    // no black frame stays: the centre is the desktop, not the empty canvas
    const c = await canvas(page);
    expect(c.bg[3], 'opaque pixel').toBe(255);
    expect(c.seq, 'a newer frame than the login one').toBeGreaterThan(0);
  });

  test('the extremes: a narrow window asks for 640 wide, a very wide one follows the card', async ({
    page,
  }) => {
    await openViewer(page, winId);
    await connect(page);
    await page.setViewportSize({ width: 500, height: 700 });
    await expect
      .poll(() => winLog('resize').at(-1)?.req_width, { message: 'narrow window asks for 640' })
      .toBe(640);
    await expect.poll(async () => (await canvas(page)).w).toBe(640);

    // A very wide window: the page's container has a maximum width, so the card (and the request)
    // stops growing there; the desktop follows the card, never above the agent's 4096 clamp.
    await page.setViewportSize({ width: 4600, height: 900 });
    await expect
      .poll(async () => {
        const want = await wantedSize(page);
        const last = winLog('resize').at(-1);
        return `${last?.req_width}==${want.width}`;
      }, { message: 'the request follows the card at a very wide window', timeout: 20_000 })
      .toMatch(/^(\d+)==\1$/);
    const wide = await wantedSize(page);
    expect(wide.width, 'wider than the narrow case').toBeGreaterThan(640);
    await expect.poll(async () => (await canvas(page)).w).toBe(even(wide.width));
  });

  test('mouse, keyboard, wheel and Ctrl+Alt+Del reach the agent; typing changes the picture', async ({
    page,
  }) => {
    await openViewer(page, winId);
    await connect(page);
    const target = page.locator('canvas.vnc-canvas');
    await expectDesktop(page, even((await wantedSize(page)).width), even((await wantedSize(page)).height), 0);

    const rect = await target.evaluate((c) => {
      const r = c.getBoundingClientRect();
      return { w: (c as HTMLCanvasElement).width, cssW: r.width };
    });
    await target.click({ position: { x: 100, y: 60 } });
    await expect.poll(() => winLog('mousedown').length).toBe(1);
    const down = winLog('mousedown')[0];
    const scale = rect.w / rect.cssW;
    expect(Math.abs((down.x as number) - Math.round(100 * scale))).toBeLessThanOrEqual(2);
    expect(Math.abs((down.y as number) - Math.round(60 * scale))).toBeLessThanOrEqual(2);
    expect(down.button).toBe(0);
    expect(winLog('mouseup')).toHaveLength(1);
    // the click changed the picture (scene 1)
    await expect.poll(async () => isScene((await canvas(page)).bg, 1)).toBe(true);
    expect(down.repaint, "a left click changes what the desktop shows").toBe(true);

    await page.keyboard.press('a');
    await expect.poll(() => winLog('keydown').length).toBe(1);
    expect(winLog('keydown')[0].code).toBe('KeyA');
    expect(winLog('keydown')[0].key).toBe('a');
    await expect.poll(() => winLog('keyup').length, { message: 'the key release arrives' }).toBe(1);
    expect(winLog('keyup')[0].code).toBe('KeyA');
    await expect.poll(async () => isScene((await canvas(page)).bg, 2)).toBe(true);
    expect(winLog('keydown')[0].repaint, 'a printable key changes the desktop').toBe(true);

    // An input that changes nothing on a desktop (a modifier key) is logged but draws no frame:
    // the picture and its frame number stay as they are (the simulator repaints on a real scene
    // change only, at the agent's frame rate, not on every key).
    const before = await canvas(page);
    await page.keyboard.press('Shift');
    await expect.poll(() => winLog('keydown').length, { message: 'the Shift key arrives' }).toBe(2);
    expect(winLog('keydown')[1].repaint).toBe(false);
    await page.waitForTimeout(700);
    const after = await canvas(page);
    expect({ seq: after.seq, bg: after.bg }, 'no new frame for a modifier').toEqual({
      seq: before.seq,
      bg: before.bg,
    });

    await target.hover();
    await page.mouse.wheel(0, 120);
    await expect.poll(() => winLog('wheel').length).toBeGreaterThan(0);
    expect(winLog('wheel')[0].dy).toBeGreaterThan(0);

    await page.locator('.rdp-toolbar button').first().click();
    await expect.poll(() => winLog('ctrl_alt_del').length).toBe(1);
  });

  test('desktop audio frames are decoded and scheduled for playback', async ({ page }) => {
    await openViewer(page, winId);
    await connect(page);
    win.send('audio 200 44100 2'); // ten 20 ms packets of a 440 Hz tone, stereo
    await expect
      .poll(() => page.evaluate(() => (window as any).__audio.starts), { timeout: 10_000 })
      .toBeGreaterThanOrEqual(10);
    const audio = await page.evaluate(() => (window as any).__audio);
    expect(audio.rates).toEqual([44100]);
    expect(audio.channels).toEqual([2]);
    expect(audio.seconds).toBeGreaterThan(0.19);
    expect(audio.seconds).toBeLessThan(0.21);
  });

  test('malformed frames are ignored and the session carries on', async ({ page }) => {
    await openViewer(page, winId);
    await connect(page);
    const before = await page.evaluate(() => (window as any).__audio.starts);
    win.send('raw 7fdeadbeef'); // an unknown tag
    win.send('raw 01deadbeef00'); // a frame tag over a body that is not a JPEG
    win.send('raw 0201000000020000'); // audio at 1 Hz: out of range
    win.send('raw 0201'); // audio cut short
    win.send('raw 03'); // a status without a body
    win.send('raw 037b'); // a status that is not JSON
    win.send('status {"type":"nonsense"}'); // a status the viewer does not know
    // the page is alive: a later frame still draws, and nothing was played
    win.send('frame 900 600');
    // Not "the canvas is 900x600 now": that is a state, and the viewer legitimately asks for a new
    // size when the card around the canvas changes (the simulator answers a resize with a frame),
    // which paints over the test's frame within ~400 ms (QA: laptop-1440 red in 2 of 2 full runs under load). The
    // draw log (`__draws`, see `instrument`) is an event: the frame WAS drawn.
    await expect
      .poll(
        () =>
          page.evaluate(() =>
            ((window as any).__draws as number[][]).some((d) => d[0] === 900 && d[1] === 600),
          ),
        { message: 'a later, valid frame is still drawn (a 900x600 draw happened)' },
      )
      .toBe(true);
    expect(await page.evaluate(() => (window as any).__audio.starts)).toBe(before);
    await expect(page.locator('.rdp-toolbar')).toBeVisible();
  });

  test('the microphone: packets in the format the agent announced reach it', async ({ page }) => {
    await openViewer(page, winId);
    await connect(page);
    const mic = page.locator('.rdp-toolbar button').nth(1);
    await mic.click();
    // on, but the remote session is not recording yet: the idle hint is shown
    await expect(page.locator('.rdp-toolbar .rdp-hint')).toBeVisible();
    await expect(page.locator('.rdp-toolbar .rdp-error-inline')).toHaveCount(0);
    expect(winLog("mic"), "nothing is sent before the agent asks for the mic").toHaveLength(0);
    expect(winLog("mic_dropped"), "nor dropped by the agent for being early").toHaveLength(0);

    win.send('mic-open 16000 1 640');
    await expect(page.locator('.rdp-toolbar .rdp-hint')).toHaveCount(0);
    await expect
      .poll(() => winLog('mic').length, { message: 'microphone packets', timeout: 15_000 })
      .toBeGreaterThanOrEqual(4);
    // The simulator re-chunks what arrives into the announced packet size (the agent's
    // `MicState::push`): every packet it forwarded is exactly `packet_size` bytes, and what the
    // viewer sent is accounted for (forwarded plus the sub-packet remainder it keeps).
    const snap = winLog('mic'); // one snapshot: the viewer keeps sending while this runs
    const packets = snap.flatMap((m) => m.packets as number[]);
    expect(new Set(packets), 'every forwarded packet is 640 bytes').toEqual(new Set([640]));
    const inBytes = snap.reduce((n, m) => n + (m.bytes as number), 0);
    expect(inBytes, 'bytes in = packets out + the pending remainder').toBe(
      packets.length * 640 + (snap.at(-1)!.pending as number),
    );
    expect(winLog('mic_dropped').filter((m) => m.reason === 'backlog'), 'no backlog drop at a steady rate').toHaveLength(0);

    win.send('mic-close');
    await expect(page.locator('.rdp-toolbar .rdp-hint')).toBeVisible();
    await page.waitForTimeout(1200);
    const forwarded = winLog('mic').length;
    await page.waitForTimeout(1200);
    // the agent disarmed the sink: whatever is still in flight is dropped and logged as dropped,
    // none is forwarded
    expect(winLog('mic').length, 'no packet is forwarded after mic_close').toBe(forwarded);
  });

  test('the session ends when the agent says so: no reconnect, the page shows disconnected', async ({
    page,
  }) => {
    await openViewer(page, winId);
    await connect(page);
    const tag = page.locator('nz-tag').first();
    const connected = await tag.innerText();
    win.send('end');
    await expect.poll(() => tag.innerText(), { message: 'the connection tag changed' }).not.toBe(connected);
    await page.waitForTimeout(3000);
    expect(winLog('vnc_start'), 'the viewer did not reconnect').toHaveLength(1);
    expect(winLog('agent_stopped')).toHaveLength(1);
  });

  test('a drop after connect surfaces as an error and the form logs in again', async ({ page }) => {
    await openViewer(page, winId);
    await connect(page, 'dropper', 'x');
    await expect(page.locator('form.rdp-login .rdp-error')).toContainText(
      'Remote Desktop connection closed',
      { timeout: 10_000 },
    );
    await expect(page.locator('.rdp-toolbar')).toHaveCount(0);
    await expect(page.locator('canvas.vnc-canvas')).toHaveClass(/vnc-hidden/);
    await fillLogin(page, 'alice', 'x');
    await submitLogin(page);
    await expect(page.locator('.rdp-toolbar')).toBeVisible();
  });

  test('after the socket drops and reconnects the sign-in form returns (user name kept, password gone) and a manual sign-in connects', async ({
    page,
  }) => {
    await openViewer(page, winId);
    await connect(page, 'alice', 'Windows-pw-2');
    expect(winLog('vnc_start')).toHaveLength(1);
    expect(winLog('rdp_login')).toHaveLength(1);
    const dropped = (await canvas(page)).seq;
    await page.evaluate(() => {
      const sockets = (window as any).__sockets as WebSocket[];
      sockets[sockets.length - 1].close();
    });

    // VEZHA-26 R4v: the password is not kept past the login frame, so the viewer cannot sign in
    // again by itself. The form comes back with the user name filled in, the password empty and
    // the "sign in again" hint (a polite status region), on a NEW tunnel session.
    const hint = page.locator('[data-testid="rdp-relogin"]');
    await expect(hint, 'the sign-in-again hint').toBeVisible({ timeout: 30_000 });
    await expect(hint).toHaveAttribute('role', 'status');
    await expect(hint).toHaveAttribute('aria-live', 'polite');
    await expect(page.locator('form.rdp-login input[name="username"]')).toHaveValue('alice');
    await expect(page.locator('form.rdp-login input[name="password"]')).toHaveValue('');
    await expect(page.locator('.rdp-toolbar')).toHaveCount(0);
    await expect(page.locator('canvas.vnc-canvas')).toHaveClass(/vnc-hidden/);
    await expect
      .poll(() => winLog('vnc_start').length, { message: 'the reconnect opened a new tunnel session' })
      .toBe(2);
    // and it stays that way: no second rdp_login on its own
    await page.waitForTimeout(2500);
    expect(
      winLog('rdp_login').length,
      `no automatic re-login; log: ${JSON.stringify(winLog().map((e) => [e.kind, e.session.slice(0, 4), e.t_ms]))}`,
    ).toBe(1);
    await expect(page.locator('form.rdp-login button[type="submit"]')).toBeEnabled();

    // a manual sign-in on the new session sends the second rdp_login and reaches connected
    await page.locator('form.rdp-login input[name="password"]').fill('Windows-pw-3');
    await submitLogin(page);
    await expect(page.locator('.rdp-toolbar')).toBeVisible();
    const [first, second] = winLog('rdp_login');
    expect(winLog('rdp_login')).toHaveLength(2);
    expect(second.session, 'on the new tunnel session').not.toBe(first.session);
    expect(second.username).toBe('alice');
    expect(second.password_sha256, 'the password typed again, not the first one').toBe(sha('Windows-pw-3'));
    expect(second.password_sha256).not.toBe(first.password_sha256);
    await expectDesktop(page, even((await wantedSize(page)).width), even((await wantedSize(page)).height), 0);
    expect((await canvas(page)).seq, 'a frame of the new session').toBeLessThanOrEqual(Math.max(1, dropped));
    expect(
      (await statuses(page)).filter((s) => s['type'] === 'rdp_connected'),
      'connected twice: once per session',
    ).toHaveLength(2);
  });

  test('a second rdp_login on a live session is ignored by the bridge', async ({ page }) => {
    await openViewer(page, winId);
    await connect(page, 'alice', 'Windows-pw-4');
    const size = await canvas(page);
    // the form is gone while connected, so send the message the way the viewer would (a binary
    // frame holding the JSON): the agent hands it to the running bridge, which ignores it
    await page.evaluate(() => {
      const sockets = (window as any).__sockets as WebSocket[];
      sockets[sockets.length - 1].send(
        new TextEncoder().encode(
          JSON.stringify({ type: 'rdp_login', username: 'mallory', password: 'x', width: 800, height: 600 }),
        ),
      );
    });
    await expect
      .poll(() => winLog('rdp_login_ignored').length, { message: 'the agent logged the ignored login' })
      .toBe(1);
    expect(winLog('rdp_login_ignored')[0].reason).toBe('bridge_live');
    expect(winLog('rdp_login'), 'no second login was processed').toHaveLength(1);
    await page.waitForTimeout(1000);
    const after = await canvas(page);
    expect({ w: after.w, h: after.h }, 'the desktop keeps its size').toEqual({ w: size.w, h: size.h });
    expect(
      (await statuses(page)).filter((s) => s['type'] === 'rdp_connected'),
      'no second rdp_connected',
    ).toHaveLength(1);
    await expect(page.locator('.rdp-toolbar')).toBeVisible();
  });

  test('the viewer keepalive reaches the agent as an empty message', async ({ page }) => {
    test.setTimeout(90_000);
    await openViewer(page, winId);
    await connect(page);
    await expect
      .poll(() => winLog('keepalive').length, { message: 'a 20 s keepalive', timeout: 40_000 })
      .toBeGreaterThanOrEqual(1);
  });

  // ───────────── the viewer's own deadlines (VEZHA-26 R4v), driven by the page clock ─────────────
  //
  // The deadlines are constants of the viewer (15 s for the login acknowledgement, 75 s for the
  // desktop) and production code has no test hook, so the specs do not wait for them: Playwright's
  // page clock jumps the page's timers forward after the real login went out. The agent side is the
  // simulator's `mute` (no answer at all) and `stuck` (rdp_connecting, then nothing) logins.
  //
  // The fake clock is installed only once the form is ready and just before the submit (the viewer
  // arms its deadlines in the submit handler, so they are fake timers), because with it the page's
  // own retry polling (Playwright's `expect(locator)` retries on animation frames) does not run
  // on its own: after the install every wait is `eventually`, which advances the fake clock by 100 ms
  // per attempt, and the long jumps are `fastForward`.

  /** Open the viewer, type the login, install the fake clock, submit: the deadlines are armed on it. */
  async function submitWithFakeTimers(page: Page, username: string): Promise<void> {
    await openViewer(page, winId);
    await fillLogin(page, username, 'x');
    const button = page.locator('form.rdp-login button[type="submit"]');
    await expect(button, 'Connect enabled: the socket is open').toBeEnabled();
    await page.clock.install();
    await button.click();
    // Freeze the page's time right after the submit armed the deadlines: from here it moves only
    // by `fastForward` / `runFor`. A clock that also ran in real time made the "not yet" checks
    // depend on how slow the host was (r5 and r8 of the QA-fix run had one flaky each, on a
    // loaded host). `pauseAt` jumps to its target, so it is a little ahead of now (2 s).
    await page.clock.pauseAt(new Date(Date.now() + 2000));
  }

  /** A retrying check that lets the fake page clock run 100 ms per attempt. */
  async function eventually(page: Page, message: string, check: () => Promise<boolean>): Promise<void> {
    await expect
      .poll(
        async () => {
          await page.clock.runFor(100);
          return check();
        },
        { message },
      )
      .toBe(true);
  }

  const shown = (page: Page, sel: string) => async () => (await page.locator(sel).count()) > 0;
  const absent = (page: Page, sel: string) => async () => (await page.locator(sel).count()) === 0;
  const submitDisabled = (page: Page) => async () =>
    page.locator('form.rdp-login button[type="submit"]').isDisabled();
  const submitEnabled = (page: Page) => async () =>
    page.locator('form.rdp-login button[type="submit"]').isEnabled();

  test('no answer to the login within 15 s: the form comes back with "no answer", the user name kept', async ({
    page,
  }) => {
    await submitWithFakeTimers(page, 'mute');
    await expect.poll(() => winLog('rdp_login').length, { message: 'the login reached the agent' }).toBe(1);
    await eventually(page, 'waiting for the agent: connecting', submitDisabled(page));
    await page.clock.fastForward(8_000);
    await eventually(page, 'no message yet at 8 s', absent(page, '[data-testid="rdp-no-ack"]'));
    await page.clock.fastForward(8_000);
    const sel = '[data-testid="rdp-no-ack"]';
    await eventually(page, 'the no-answer message after 15 s', shown(page, sel));
    const alert = page.locator(sel);
    await expect(alert).toHaveAttribute('role', 'alert');
    await expect(alert).toContainText('The agent did not answer the sign-in');
    await eventually(page, 'the form is usable again', submitEnabled(page));
    await expect(page.locator('form.rdp-login input[name="username"]')).toHaveValue('mute');
    await expect(page.locator('.rdp-toolbar')).toHaveCount(0);
  });

  test('an agent that says connecting and then nothing: after 75 s the viewer reports a timeout', async ({
    page,
  }) => {
    await submitWithFakeTimers(page, 'stuck');
    await expect
      .poll(async () => (await statuses(page)).some((s) => s['type'] === 'rdp_connecting'), {
        message: 'the agent acknowledged the login',
      })
      .toBe(true);
    // past 15 s: the acknowledgement deadline was cancelled by rdp_connecting, nothing happens
    await page.clock.fastForward(20_000);
    await eventually(page, 'no no-answer message', absent(page, '[data-testid="rdp-no-ack"]'));
    await eventually(page, 'no timeout yet', absent(page, '[data-testid="rdp-timeout"]'));
    // 55 s in: still waiting (the agent has up to 20 s of host preparation and 30 s of connecting). The
    // clock is paused after the submit (`pauseAt`) and moves only by `fastForward` / `runFor` (100 ms
    // per `eventually` attempt), never in real time, so a loaded host adds no seconds here: the margin
    // (55 s against the 75 s deadline) is the spec's own choice, not a guard against a running clock.
    await page.clock.fastForward(35_000);
    await eventually(page, 'no timeout at 55 s', absent(page, '[data-testid="rdp-timeout"]'));
    await eventually(page, 'still connecting', submitDisabled(page));
    await page.clock.fastForward(25_000);
    const sel = '[data-testid="rdp-timeout"]';
    await eventually(page, 'the timeout message after 75 s', shown(page, sel));
    await expect(page.locator(sel)).toHaveAttribute('role', 'alert');
    await expect(page.locator(sel)).toContainText('did not open a desktop in time');
    await eventually(page, 'the form is usable again', submitEnabled(page));
  });

  test('a late rdp_connecting after the no-answer message re-arms the connect deadline', async ({
    page,
  }) => {
    await submitWithFakeTimers(page, 'mute');
    await expect.poll(() => winLog('rdp_login').length).toBe(1);
    await page.clock.fastForward(16_000);
    await eventually(page, 'the no-answer message', shown(page, '[data-testid="rdp-no-ack"]'));
    // the bridge was only slow: it speaks up after the viewer gave up
    win.send('status {"type":"rdp_connecting"}');
    await eventually(page, 'the message is gone', absent(page, '[data-testid="rdp-no-ack"]'));
    await eventually(page, 'connecting again', submitDisabled(page));
    // and the view cannot stay there for ever: a connect deadline runs again
    await page.clock.fastForward(76_000);
    await eventually(page, 'the timeout message', shown(page, '[data-testid="rdp-timeout"]'));
  });


  // ───────────── what the agent can show (VEZHA-26 G4, R4v, E-VIEW) ─────────────
  //
  // Until E-VIEW the viewer took the first raw 0xFF frame of a Windows server for "an agent from before
  // the bridge" and refused to draw it: the agent of a USER session (capture loop on, bridge present)
  // was told to update. Now the agent says what it can show (`vnc_hello`), and without a hello a raw
  // frame is a desktop.

  const drawsOf = (page: Page) => page.evaluate(() => ((window as any).__draws as number[][]).length);

  test.describe('an old Windows agent (raw 0xFF frames, rdp_login ignored, no hello)', () => {
    test('its desktop is drawn: no "too old" alert, the sign-in is offered beside the picture', async ({
      page,
    }) => {
      await instrument(page);
      await page.goto(viewerUrl(legacyId));
      await expect.poll(() => drawsOf(page), { message: 'a legacy frame was painted', timeout: 20_000 }).toBeGreaterThan(0);
      await expect(page.locator('[data-testid="rdp-agent-too-old"]')).toHaveCount(0);
      await expect(page.locator('canvas.vnc-canvas')).not.toHaveClass(/vnc-hidden/);
      await expect(page.locator('[data-testid="vnc-open-login"]')).toBeVisible();
      await expect(page.locator('[data-testid="vnc-diag-caps"]')).toContainText('nothing');
    });
  });

  test.describe('the agent of a user session (hello: capture legacy, bridge available)', () => {
    test('shows the desktop, answers the probe, and a sign-in takes the session over', async ({ page }) => {
      await instrument(page);
      await page.goto(viewerUrl(interactiveId));
      await expect.poll(() => drawsOf(page), { message: 'the desktop stream was painted', timeout: 20_000 }).toBeGreaterThan(0);
      await expect(page.locator('[data-testid="vnc-diag-path"]')).toHaveAttribute('data-source', 'agent');
      await expect(page.locator('[data-testid="vnc-diag-path"]')).toHaveAttribute('data-path', 'legacy');
      await expect(page.locator('[data-testid="vnc-diag-caps"]')).toContainText('Windows sign-in available');
      await expect(page.locator('[data-testid="rdp-agent-too-old"]')).toHaveCount(0);
      await expect(page.locator('[data-testid="agent-predates-bridge"]')).toHaveCount(0);
      await expect(page.locator('form.rdp-login')).toHaveCount(0);
      // the simulator logged the probe and that it answered it
      await expect
        .poll(() => interactive.readLog().some((e) => e.kind === 'probe' && (e as any).answered === true))
        .toBe(true);
      // one click opens the sign-in over the picture; connecting moves the session to the bridge
      await page.locator('[data-testid="vnc-open-login"]').click();
      await expect(page.locator('form.rdp-login')).toBeVisible();
      await connect(page);
      const drawsAtConnect = await drawsOf(page);
      expect(drawsAtConnect).toBeGreaterThan(0);
      await expect(page.locator('[data-testid="rdp-agent-too-old"]')).toHaveCount(0);
    });
  });

  // VEZHA-26 E-VIEW-2 (QA F3): a failed sign-in beside the desktop. The current agent restarts its
  // capture loop when the bridge ends (the simulator mirrors it, and the lifecycle table both read
  // pins that); an agent from before that fix does not, and the viewer then asks for a new session
  // on "Back to the screen" instead of showing the last frame frozen.
  test.describe('a failed sign-in of a user-session agent, then "Back to the screen"', () => {
    const failSignIn = async (page: Page) => {
      await page.locator('[data-testid="vnc-open-login"]').click();
      await fillLogin(page, 'alice', 'wrong-password');
      await submitLogin(page);
      await expect(page.locator('form.rdp-login .rdp-error')).toContainText('Login failed');
    };

    test('the agent resumes its stream: the desktop is live again, the session is the same', async ({ page }) => {
      const starts = () => interactive.readLog().filter((e) => e.kind === 'vnc_start').length;
      await instrument(page);
      await page.goto(viewerUrl(interactiveId));
      await expect.poll(() => drawsOf(page), { message: 'the desktop stream was painted', timeout: 20_000 }).toBeGreaterThan(0);
      const startsBefore = starts();
      await failSignIn(page);
      const drawsAtFailure = await drawsOf(page);
      await expect
        .poll(() => drawsOf(page), { message: 'the capture loop is back while the error is read', timeout: 20_000 })
        .toBeGreaterThan(drawsAtFailure);
      await page.locator('[data-testid="vnc-close-login"]').click();
      await expect(page.locator('canvas.vnc-canvas')).not.toHaveClass(/vnc-hidden/);
      const drawsAtBack = await drawsOf(page);
      await expect
        .poll(() => drawsOf(page), { message: 'the picture keeps updating', timeout: 20_000 })
        .toBeGreaterThan(drawsAtBack);
      expect(starts(), 'no new session was needed').toBe(startsBefore);
    });

    test('an agent from before the fix does not: Back asks for a new session and the desktop returns', async ({ page }) => {
      const starts = () => interactiveNoResume.readLog().filter((e) => e.kind === 'vnc_start').length;
      await instrument(page);
      await page.goto(viewerUrl(interactiveNoResumeId));
      await expect.poll(() => drawsOf(page), { message: 'the desktop stream was painted', timeout: 20_000 }).toBeGreaterThan(0);
      const startsBefore = starts();
      await failSignIn(page);
      await page.locator('[data-testid="vnc-close-login"]').click();
      await expect
        .poll(starts, { message: 'the viewer asked for a new session', timeout: 30_000 })
        .toBe(startsBefore + 1);
      const drawsAtBack = await drawsOf(page);
      await expect
        .poll(() => drawsOf(page), { message: 'the new session streams the desktop', timeout: 30_000 })
        .toBeGreaterThan(drawsAtBack);
      await expect(page.locator('canvas.vnc-canvas')).not.toHaveClass(/vnc-hidden/);
    });
  });

  test.describe('a bridge agent from before the hello, in a user session (raw frames, no answer to the probe)', () => {
    test('is not "too old" either: the desktop is drawn and the sign-in works', async ({ page }) => {
      await instrument(page);
      await page.goto(viewerUrl(interactiveNoHelloId));
      await expect.poll(() => drawsOf(page), { message: 'the desktop stream was painted', timeout: 20_000 }).toBeGreaterThan(0);
      await expect(page.locator('[data-testid="vnc-diag-path"]')).toHaveAttribute('data-source', 'detected');
      await expect(page.locator('[data-testid="rdp-agent-too-old"]')).toHaveCount(0);
      await expect
        .poll(() => interactiveNoHello.readLog().filter((e) => e.kind === 'probe').length, { message: 'it was asked', timeout: 20_000 })
        .toBeGreaterThan(0);
      expect(interactiveNoHello.readLog().some((e) => e.kind === 'probe' && (e as any).answered === true)).toBe(false);
      await page.locator('[data-testid="vnc-open-login"]').click();
      await connect(page);
    });
  });

  test.describe('the service (hello: capture none, bridge available)', () => {
    test('offers the sign-in at once and sends no picture', async ({ page }) => {
      await instrument(page);
      await page.goto(viewerUrl(winId));
      await expect(page.locator('form.rdp-login')).toBeVisible();
      await expect(page.locator('[data-testid="vnc-diag-path"]')).toHaveAttribute('data-source', 'agent');
      await expect(page.locator('[data-testid="vnc-diag-caps"]')).toContainText('no screen to stream');
      expect(await drawsOf(page)).toBe(0);
    });
  });
});
