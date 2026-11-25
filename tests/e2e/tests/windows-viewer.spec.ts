import { createHash } from 'node:crypto';
import { rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, expect, Page } from '@playwright/test';
import { startMockAgent, MockAgentHandle, RdpLogEntry } from '../fixtures/mock-agent';
import {
  BASE_URL,
  TestUser,
  createCluster,
  createPlatformAdmin,
  generateOtp,
  issueLicense,
  loginViaKeycloak,
  newTestUser,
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
 */

// Set when the viewer ends a login that an old agent never answers with a visible message
// (VEZHA-26 R4v, G4). Unset: the spec pins the behaviour of the viewer as it was before R4v.
const EXPECT_LEGACY_TIMEOUT = process.env.VEZHA_E2E_EXPECT_LEGACY_TIMEOUT === '1';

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

  let user: TestUser;
  let clusterId: string;
  let win: MockAgentHandle;
  let winId: string;
  let legacy: MockAgentHandle;
  let legacyId: string;
  const logs: string[] = [];

  test.beforeAll(async ({ browser }, testInfo) => {
    test.setTimeout(180_000);
    user = newTestUser(testInfo.project.name.replace(/[^a-z0-9]/gi, ''));
    await createPlatformAdmin(user);
    const seed = await browser.newContext({ baseURL: BASE_URL });
    const page = await seed.newPage();
    await loginViaKeycloak(page, user);
    clusterId = await createCluster(seed, `r3-${user.username}`);

    const start = async (name: string, legacyMode: boolean) => {
      const rdpLog = join(tmpdir(), `r3-${user.username}-${name}.jsonl`);
      logs.push(rdpLog);
      const agent = await startMockAgent({
        clusterId,
        otp: await generateOtp(seed, clusterId),
        hostname: `${name}-${user.username}`,
        rdpSim: !legacyMode,
        rdpLegacy: legacyMode,
        rdpLog,
      });
      expect(agent.serverId, 'the join returned a server id').toMatch(/^[0-9a-f-]{36}$/);
      const row = await waitForServer(seed, clusterId, agent.serverId);
      expect(row.os, 'the viewer enters Windows mode on this OS').toMatch(/win/i);
      await issueLicense(seed, agent.serverId);
      return agent;
    };
    win = await start('win', false);
    winId = win.serverId;
    legacy = await start('legacy', true);
    legacyId = legacy.serverId;
    await seed.close();
  });

  test.afterAll(async () => {
    await win?.stop();
    await legacy?.stop();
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
      w['WebSocket'] = new Proxy(w['WebSocket'], {
        construct(target, args) {
          const s = new target(...(args as [string, string?]));
          w['__sockets'].push(s);
          return s;
        },
      });
    });
  }

  const viewerUrl = (serverId: string) => `/clusters/${clusterId}/servers/${serverId}/vnc`;

  /** Sign in, open the viewer of a server, wait until its socket is up (the form's Connect works). */
  async function openViewer(page: Page, serverId: string): Promise<void> {
    await instrument(page);
    await loginViaKeycloak(page, user);
    await page.goto(viewerUrl(serverId));
    await expect(page.locator('form.rdp-login'), 'Windows login form').toBeVisible();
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

  // gray level of the scene n (rdp_inband.rs SCENE_LEVELS)
  const SCENE = [60, 110, 160, 210];
  const near = (got: number, want: number) => Math.abs(got - want) <= 4;

  async function expectDesktop(page: Page, w: number, h: number, scene: number): Promise<void> {
    await expect
      .poll(async () => {
        const c = await canvas(page);
        return `${c.w}x${c.h} bg ${near(c.bg[0], SCENE[scene]) ? 'scene' + scene : c.bg[0]}`;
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
    await expect.poll(async () => near((await canvas(page)).bg[0], SCENE[1])).toBe(true);

    await page.keyboard.press('a');
    await expect.poll(() => winLog('keydown').length).toBe(1);
    expect(winLog('keydown')[0].code).toBe('KeyA');
    expect(winLog('keydown')[0].key).toBe('a');
    await expect.poll(() => winLog('keyup').length, { message: 'the key release arrives' }).toBe(1);
    expect(winLog('keyup')[0].code).toBe('KeyA');
    await expect.poll(async () => near((await canvas(page)).bg[0], SCENE[2])).toBe(true);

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
    expect(winLog('mic'), 'nothing is sent before the agent asks for the mic').toHaveLength(0);

    win.send('mic-open 16000 1 640');
    await expect(page.locator('.rdp-toolbar .rdp-hint')).toHaveCount(0);
    await expect
      .poll(() => winLog('mic').length, { message: 'microphone packets', timeout: 15_000 })
      .toBeGreaterThanOrEqual(4);
    expect(new Set(winLog('mic').map((m) => m.bytes))).toEqual(new Set([640]));

    win.send('mic-close');
    await expect(page.locator('.rdp-toolbar .rdp-hint')).toBeVisible();
    const sent = winLog('mic').length;
    await page.waitForTimeout(1200);
    expect(winLog('mic').length, 'no packets after mic_close').toBeLessThanOrEqual(sent + 1);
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

  test('after the socket drops and reconnects the viewer logs in again by itself', async ({
    page,
  }) => {
    await openViewer(page, winId);
    await connect(page, 'alice', 'Windows-pw-2');
    expect(winLog('vnc_start')).toHaveLength(1);
    // age the first session: two key presses push its frame number to at least 2 and its scene to
    // 2, so a frame of the NEW session (number 0, scene 0; 1 after a layout resize) is told apart
    await page.locator('canvas.vnc-canvas').focus();
    await page.keyboard.press('a');
    await page.keyboard.press('b');
    await expect
      .poll(async () => (await canvas(page)).seq)
      .toBeGreaterThanOrEqual(2);
    const aged = (await canvas(page)).seq;
    await page.evaluate(() => {
      const sockets = (window as any).__sockets as WebSocket[];
      sockets[sockets.length - 1].close();
    });
    await expect
      .poll(() => winLog('rdp_login').length, { message: 're-login on the new session', timeout: 30_000 })
      .toBeGreaterThanOrEqual(2);
    await page.waitForTimeout(2000);
    expect(
      winLog('rdp_login').length,
      `one re-login per reconnect; log: ${JSON.stringify(winLog().map((e) => [e.kind, e.session.slice(0, 4), e.t_ms]))}`,
    ).toBe(2);
    const [first, second] = winLog('rdp_login');
    expect(second.session, 'a new tunnel session').not.toBe(first.session);
    expect(second.password_sha256, 'the same credentials, from memory').toBe(sha('Windows-pw-2'));
    await expect(page.locator('[role="status"]'), 'the "new session" notice').toBeVisible();
    await expect
      .poll(async () => {
        const c = await canvas(page);
        return c.seq < aged && near(c.bg[0], SCENE[0]);
      }, { message: 'a frame of the new session is drawn', timeout: 15_000 })
      .toBe(true);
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

  // ───────────── an agent from before the bridge (VEZHA-26 G4) ─────────────

  test.describe('an old Windows agent (raw 0xFF frames, rdp_login ignored)', () => {
    async function login(page: Page): Promise<void> {
      await openViewer(page, legacyId);
      await fillLogin(page, 'alice', 'x');
      await submitLogin(page);
      // the agent got the login and ignored it, and it streams raw frames meanwhile
      await expect
        .poll(() => logFrom(legacy, 0)('ignored_by_legacy').length, { timeout: 10_000 })
        .toBeGreaterThanOrEqual(1);
    }

    test('current behaviour: the viewer drops the frames and waits for ever (G4)', async ({
      page,
    }) => {
      test.skip(EXPECT_LEGACY_TIMEOUT, 'VEZHA_E2E_EXPECT_LEGACY_TIMEOUT=1: the R4v behaviour is tested');
      await login(page);
      await page.waitForTimeout(8000);
      // the user sees: a form whose button spins, no error, no desktop: a blank page
      await expect(page.locator('canvas.vnc-canvas')).toHaveClass(/vnc-hidden/);
      await expect(page.locator('form.rdp-login .rdp-error')).toHaveCount(0);
      await expect(page.locator('.rdp-toolbar')).toHaveCount(0);
      await expect(page.locator('form.rdp-login button[type="submit"]')).toBeDisabled();
    });

    test('R4v behaviour: the user is told the agent is too old instead of waiting', async ({
      page,
    }) => {
      test.skip(!EXPECT_LEGACY_TIMEOUT, 'set VEZHA_E2E_EXPECT_LEGACY_TIMEOUT=1 once R4v is in the viewer');
      test.setTimeout(120_000);
      await login(page);
      await expect(
        page.locator('form.rdp-login .rdp-error'),
        'a visible message within the connecting timeout',
      ).toBeVisible({ timeout: 60_000 });
      await expect(page.locator('form.rdp-login button[type="submit"]')).toBeEnabled();
    });
  });
});
