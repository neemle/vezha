import { spawn, ChildProcess } from 'node:child_process';
import { setTimeout as wait } from 'node:timers/promises';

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
 */

export interface MockAgentOptions {
  endpoint?: string; // default: VEZHA_E2E_GRPC_ENDPOINT
  clusterId?: string;
  serverId?: string;
  otp: string;
  hostname?: string;
  pattern?: 'sin' | 'flat';
  durationSecs?: number;
}

export interface MockAgentHandle {
  proc: ChildProcess;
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
  const args: string[] = [
    '--endpoint',
    endpoint,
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

  const proc = spawn(BIN, args, {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, RUST_LOG: process.env.RUST_LOG || 'mock_agent=info' },
  });

  // Wait briefly for the agent to enrol and stream its first sample.
  // The SPA's /servers list polls every few seconds; we want at
  // least one sample on the wire before tests query.
  await wait(2000);

  return {
    proc,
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
