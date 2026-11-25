import { appendFileSync, chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/**
 * The secrets of ONE run, kept out of every artifact directory (VEZHA-26 R3 QA-fix, finding 3).
 *
 * A run generates secrets (the test users' passwords, the session cookies, the join OTPs) and
 * reads one from the environment (the Keycloak admin password). None of them may end up in
 * `test-results/` or `playwright-report/`, which CI uploads: `scripts/scan-artifacts.sh` greps
 * those directories for exactly the values registered here, and `mask()` removes them from
 * the text of errors the fixtures throw (agent logs, API response bodies).
 *
 * Where: `VEZHA_E2E_STATE_DIR` (default `<tmpdir>/vezha-e2e-state`), mode 0700, never inside the
 * repository checkout and never inside an artifact directory:
 *   secrets.txt   one registered secret per line (workers of all projects append to it)
 *   users.txt     the id of every Keycloak user the run created (global teardown deletes them)
 *   started.json  the start time of the run (the sweeper deletes older leftovers)
 */

export function stateDir(): string {
  return process.env.VEZHA_E2E_STATE_DIR || join(tmpdir(), 'vezha-e2e-state');
}

export function ensureStateDir(): string {
  const dir = stateDir();
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    chmodSync(dir, 0o700);
  } catch {
    /* not supported on this file system */
  }
  return dir;
}

const known = new Set<string>();

function append(file: string, line: string): void {
  const dir = ensureStateDir();
  const path = join(dir, file);
  const fresh = !existsSync(path);
  appendFileSync(path, line + '\n', { mode: 0o600 });
  if (fresh) {
    try {
      chmodSync(path, 0o600);
    } catch {
      /* not supported on this file system */
    }
  }
}

/** Remember a secret: it is masked in thrown errors and searched for by the artifact scan. */
export function registerSecret(value: string | undefined | null): void {
  // short values would mask ordinary words and make a scan of `ok` meaningless
  if (!value || value.length < 8 || known.has(value)) return;
  known.add(value);
  append('secrets.txt', value.replace(/\r?\n/g, ' '));
}

/** The secrets of the run (this process's, plus what other workers registered). */
export function knownSecrets(): string[] {
  const all = new Set(known);
  const path = join(stateDir(), 'secrets.txt');
  if (existsSync(path)) {
    for (const line of readFileSync(path, 'utf8').split('\n')) if (line.length >= 8) all.add(line);
  }
  const admin = process.env.VEZHA_E2E_KC_ADMIN_PASSWORD;
  if (admin && admin.length >= 8) all.add(admin);
  return [...all];
}

/** `text` with every known secret replaced by `***`. */
export function mask(text: string): string {
  let out = text;
  for (const s of knownSecrets()) out = out.split(s).join('***');
  return out;
}

export function recordCreatedUser(id: string): void {
  append('users.txt', id);
}

export function createdUserIds(): string[] {
  const path = join(stateDir(), 'users.txt');
  if (!existsSync(path)) return [];
  return readFileSync(path, 'utf8')
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);
}

export function writeRunStart(ms: number): void {
  const dir = ensureStateDir();
  writeFileSync(join(dir, 'started.json'), JSON.stringify({ startedAt: ms }), { mode: 0o600 });
}

export function readRunStart(): number | undefined {
  const path = join(stateDir(), 'started.json');
  if (!existsSync(path)) return undefined;
  return (JSON.parse(readFileSync(path, 'utf8')) as { startedAt: number }).startedAt;
}
