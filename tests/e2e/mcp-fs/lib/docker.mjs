// A small client of the Docker Engine API over its unix socket (no docker CLI is needed in the runner
// container, only the socket). It is allowed to touch containers whose name starts with the run's prefix
// and nothing else: a typo cannot pause somebody else's container on a shared host.
//
// Only what the suite needs: exec, logs, pause / unpause, start / stop / restart, inspect, ids by name.
// Nothing here removes anything (the orchestrator script removes the containers it started).
import http from 'node:http';

const SOCKET = process.env.E2E_DOCKER_SOCKET || '/var/run/docker.sock';
export const PREFIX = process.env.E2E_PREFIX || 'vezha-mcp-e2e';

function guard(name) {
  if (!name.startsWith(`${PREFIX}-`)) {
    throw new Error(`refusing to touch container "${name}": it does not start with "${PREFIX}-"`);
  }
  return name;
}

function request(method, path, body) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const req = http.request(
      {
        socketPath: SOCKET,
        method,
        path,
        headers: payload === undefined ? {} : { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks) }));
        res.on('error', reject);
      },
    );
    req.on('error', reject);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

/** Splits the multiplexed stream of an exec or of the logs of a container without a TTY. */
export function demux(buffer) {
  const out = [];
  const err = [];
  let at = 0;
  while (at + 8 <= buffer.length) {
    const kind = buffer[at];
    const size = buffer.readUInt32BE(at + 4);
    const chunk = buffer.subarray(at + 8, at + 8 + size);
    (kind === 2 ? err : out).push(chunk);
    at += 8 + size;
  }
  return { stdout: Buffer.concat(out), stderr: Buffer.concat(err) };
}

const json = (res) => JSON.parse(res.body.toString('utf8'));

/** Runs a command in a running container; resolves with the exit code and both streams as strings. */
export async function exec(name, cmd, { env = [], user } = {}) {
  const created = await request('POST', `/containers/${guard(name)}/exec`, {
    AttachStdout: true,
    AttachStderr: true,
    Cmd: cmd,
    Env: env,
    ...(user ? { User: user } : {}),
  });
  if (created.status !== 201) throw new Error(`exec create in ${name}: ${created.status} ${created.body}`);
  const { Id } = json(created);
  const started = await request('POST', `/exec/${Id}/start`, { Detach: false, Tty: false });
  if (started.status !== 200) throw new Error(`exec start in ${name}: ${started.status} ${started.body}`);
  const { stdout, stderr } = demux(started.body);
  const inspected = json(await request('GET', `/exec/${Id}/json`));
  return { code: inspected.ExitCode, stdout: stdout.toString('utf8'), stderr: stderr.toString('utf8') };
}

/** Like exec, but a non-zero exit is an error (the message carries the streams). */
export async function sh(name, script, options) {
  const out = await exec(name, ['sh', '-c', script], options);
  if (out.code !== 0) throw new Error(`sh in ${name} exited ${out.code}: ${out.stderr || out.stdout}`);
  return out.stdout;
}

/** Everything a container wrote to stdout and stderr so far, as one string (stdout first). */
export async function logs(name, { since = 0 } = {}) {
  const res = await request('GET', `/containers/${guard(name)}/logs?stdout=1&stderr=1&since=${since}`);
  if (res.status !== 200) throw new Error(`logs of ${name}: ${res.status} ${res.body}`);
  const { stdout, stderr } = demux(res.body);
  return `${stdout.toString('utf8')}${stderr.toString('utf8')}`;
}

async function act(name, verb, query = '') {
  const res = await request('POST', `/containers/${guard(name)}/${verb}${query}`);
  if (res.status !== 204 && res.status !== 304) throw new Error(`${verb} ${name}: ${res.status} ${res.body}`);
}

export const pause = (name) => act(name, 'pause');
export const unpause = (name) => act(name, 'unpause');
export const start = (name) => act(name, 'start');
export const stop = (name) => act(name, 'stop', '?t=3');
export const restart = (name) => act(name, 'restart', '?t=3');

export async function inspect(name) {
  const res = await request('GET', `/containers/${guard(name)}/json`);
  if (res.status !== 200) throw new Error(`inspect ${name}: ${res.status} ${res.body}`);
  return json(res);
}

/** The names of every container of this run (running or not). */
export async function runContainers() {
  const filters = encodeURIComponent(JSON.stringify({ name: [`${PREFIX}-`] }));
  const res = await request('GET', `/containers/json?all=1&filters=${filters}`);
  return json(res).flatMap((c) => c.Names.map((n) => n.replace(/^\//, ''))).filter((n) => n.startsWith(`${PREFIX}-`));
}
