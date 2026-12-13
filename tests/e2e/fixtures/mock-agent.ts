import { spawn, ChildProcess } from 'node:child_process';
import { readFileSync, existsSync } from 'node:fs';
import { setTimeout as wait } from 'node:timers/promises';
import { mask, registerSecret } from './secrets';

/**
 * Spawn the `mock-agent` Rust binary so tests have a populated
 * cluster to navigate. Tests depending on agent presence import
 * this fixture, await it, and tear down on completion.
 *
 * Usage in a spec:
 *
 *   import { startMockAgent } from '../fixtures/mock-agent';
 *
 *   test.describe('cluster detail with one server', () => {
 *     let agent: MockAgentHandle;
 *     test.beforeAll(async () => {
 *       agent = await startMockAgent({ otp: '123456', clusterId: 'XXX' });
 *     });
 *     test.afterAll(async () => agent.stop());
 *     // … tests …
 *   });
 *
 * Windows RDP bridge simulator (VEZHA-26 R3): `rdpSim: true` makes the agent report
 * `Windows 11 Pro` and serve the bridge's in-band protocol over the VNC tunnel;
 * `rdpLegacy: true` makes it an old Windows agent (raw 0xFF JPEG frames, `rdp_login`
 * ignored). `rdpLog` is the JSON-lines file of what the viewer sent (`readLog()`),
 * and `send()` writes a line to the agent's standard input, which steers every live
 * session: `end`, `error <text>`, `audio <ms>`, `mic-open`, `mic-close`, `frame <w> <h>`,
 * `legacy-frame`, `raw <hex>` (see rust-backend/crates/mock-agent/src/rdp_inband.rs).
 */

export interface MockAgentOptions {
  endpoint?: string; // enrollment; default: VEZHA_E2E_GRPC_ENDPOINT
  streamEndpoint?: string; // agent stream, when it is not `endpoint`; default: VEZHA_E2E_GRPC_STREAM_ENDPOINT
  clusterId?: string;
  serverId?: string;
  otp: string;
  hostname?: string;
  pattern?: 'sin' | 'flat';
  durationSecs?: number;
  /** Simulate a Windows agent with the RDP bridge (VEZHA-26 R3). */
  rdpSim?: boolean;
  /** Simulate an agent from before the bridge (implies the simulator). */
  rdpLegacy?: boolean;
  /** VEZHA-26 E-VIEW: the bridge agent of a USER session (raw capture frames until a login; hello says capture legacy). Implies the simulator. */
  rdpInteractive?: boolean;
  /** VEZHA-26 E-VIEW: a bridge agent from before the hello (never answers the viewer's probe). */
  rdpNoHello?: boolean;
  /** VEZHA-26 E-VIEW: with rdpInteractive, the capture frames are black (a locked console). */
  rdpBlack?: boolean;
  /** VEZHA-26 E-VIEW-2: with rdpInteractive, an agent from before the capture restart (the desktop stream never comes back after a sign-in ended). */
  rdpNoResume?: boolean;
  /** VEZHA-26 E-VIEW-3: with rdpInteractive, the desktop never changes: the first frame, then only the 5 s keep-frame of the real capture loop. */
  staticDesktop?: boolean;
  /** File the simulator appends what the viewer sent to (JSON lines). */
  rdpLog?: string;
  os?: string;
  agentVersion?: string;
}

/** One line of the `--rdp-log` file. */
export interface RdpLogEntry {
  kind: string;
  session: string;
  t_ms: number;
  [field: string]: unknown;
}

export interface MockAgentHandle {
  proc: ChildProcess;
  /** The server id the join returned (empty for a reconnect-less run that did not print it). */
  serverId: string;
  /** Everything the viewer sent so far (needs `rdpLog`). */
  readLog(): RdpLogEntry[];
  /** One line to the agent's standard input (needs the simulator). */
  send(line: string): void;
  stop(): Promise<void>;
}

const BIN =
  process.env.VEZHA_MOCK_AGENT_BIN ||
  'rust-backend/target/release/mock-agent';

export async function startMockAgent(
  opts: MockAgentOptions,
): Promise<MockAgentHandle> {
  const endpoint =
    opts.endpoint ||
    process.env.VEZHA_E2E_GRPC_ENDPOINT ||
    'http://localhost:5002';
  // The join (MODE=enrollment) and the agent stream (MODE=ingress, or the gRPC server embedded
  // in business-api on 5002) can be different servers: VEZHA_E2E_GRPC_STREAM_ENDPOINT is the
  // stream's, when it is not the enrollment's.
  const streamEndpoint =
    opts.streamEndpoint || process.env.VEZHA_E2E_GRPC_STREAM_ENDPOINT;
  registerSecret(opts.otp); // on the command line, and so possibly in the agent's own log
  const args: string[] = [
    '--endpoint',
    endpoint,
    ...(streamEndpoint ? ['--stream-endpoint', streamEndpoint] : []),
    '--otp',
    opts.otp,
    '--pattern',
    opts.pattern || 'sin',
  ];
  if (opts.serverId) {
    args.push('--server-id', opts.serverId);
  } else if (opts.clusterId) {
    args.push('--cluster-id', opts.clusterId);
  }
  if (opts.hostname) {
    args.push('--hostname', opts.hostname);
  }
  if (opts.durationSecs) {
    args.push('--duration-secs', String(opts.durationSecs));
  }
  const sim = !!(opts.rdpSim || opts.rdpLegacy || opts.rdpInteractive);
  if (opts.rdpSim) args.push('--rdp-sim');
  if (opts.rdpLegacy) args.push('--rdp-legacy');
  if (opts.rdpInteractive) args.push('--rdp-interactive');
  if (opts.rdpNoHello) args.push('--rdp-no-hello');
  if (opts.rdpBlack) args.push('--rdp-black');
  if (opts.rdpNoResume) args.push('--rdp-no-resume');
  if (opts.staticDesktop) args.push('--static-desktop');
  if (opts.rdpLog) args.push('--rdp-log', opts.rdpLog);
  if (opts.os) args.push('--os', opts.os);
  if (opts.agentVersion) args.push('--agent-version', opts.agentVersion);

  const proc = spawn(BIN, args, {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { ...process.env, RUST_LOG: process.env.RUST_LOG || 'mock_agent=info' },
  });

  // The output has to be drained (a full pipe would stall the agent); the two marker lines
  // are what the fixture waits for.
  let serverId = '';
  let ready = false;
  let out = '';
  let log = '';
  proc.stdout?.on('data', (chunk: Buffer) => {
    out += chunk.toString();
    log += chunk.toString();
    const id = /MOCK_AGENT_SERVER_ID (\S+)/.exec(out);
    if (id) serverId = id[1];
    if (out.includes('MOCK_AGENT_READY')) ready = true;
    if (out.length > 4096) out = out.slice(-1024);
    if (log.length > 20000) log = log.slice(-10000);
  });
  proc.stderr?.on('data', (chunk: Buffer) => {
    log += chunk.toString();
    if (log.length > 20000) log = log.slice(-10000);
  });

  if (sim) {
    // The stream is up (Hello sent, Welcome read) when the agent says so: no guessing.
    const deadline = Date.now() + 30_000;
    while (!ready) {
      if (proc.exitCode !== null) {
        // the agent's output can echo its arguments (the join OTP): masked before it is attached
        throw new Error(mask(`mock-agent exited (${proc.exitCode}) before it was ready:\n${log}`));
      }
      if (Date.now() > deadline) {
        proc.kill('SIGTERM');
        throw new Error(mask(`mock-agent not ready after 30 s:\n${log}`));
      }
      await wait(100);
    }
  } else {
    // Wait briefly for the agent to enrol and stream its first sample.
    // The SPA's /servers list polls every few seconds; we want at
    // least one sample on the wire before tests query.
    await wait(2000);
  }

  return {
    proc,
    get serverId() {
      return serverId;
    },
    readLog() {
      if (!opts.rdpLog || !existsSync(opts.rdpLog)) return [];
      // The agent appends while this reads: a last line without its newline is half written,
      // so only whole lines count (it is picked up by the next read).
      const text = readFileSync(opts.rdpLog, 'utf8');
      const whole = text.slice(0, text.lastIndexOf('\n') + 1);
      return whole
        .split('\n')
        .filter((l) => l.trim() !== '')
        .map((l) => JSON.parse(l) as RdpLogEntry);
    },
    send(line: string) {
      proc.stdin?.write(line + '\n');
    },
    async stop() {
      if (!proc.killed) proc.kill('SIGTERM');
      // Best-effort — don't block teardown forever.
      await Promise.race([
        new Promise<void>((resolve) => proc.once('exit', () => resolve())),
        wait(5000),
      ]);
    },
  };
}
