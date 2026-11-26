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
 *   secrets.txt   one registered secret per line, PLAINTEXT (workers of all projects append to it);
 *                 created with mode 0600 (owner only; chmod is a no-op on Windows file systems,
 *                 where the per-user temp directory's ACL is the protection). It is deleted by
 *                 global teardown (pass or fail), or, for `npm run test:checked`, by the
 *                 artifact scan that needs it (`scan-artifacts --cleanup`), and at the start of
 *                 the next run
 *   users.txt     the id of every Keycloak user the run created (global teardown deletes them)
 *   started.json  the start time and the id of the run (the id is the `vezha_e2e_run` attribute
 *                 of the users it creates)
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

/**
 * Remember a secret: it is masked in thrown errors and searched for by the artifact scan, which
 * reads `secrets.txt`. `persist: false` keeps it in this process only (the Keycloak admin
 * password: the scan and `knownSecrets()` read it from the environment, so it never needs to be
 * written to disk).
 */
export function registerSecret(value: string | undefined | null, persist = true): void {
  // short values would mask ordinary words and make a scan of `ok` meaningless
  if (!value || value.length < 8 || known.has(value)) return;
  known.add(value);
  if (persist) append('secrets.txt', value.replace(/\r?\n/g, ' '));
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

/** Start of the run: its time and its id (the marker attribute of the users it creates). */
export function writeRunStart(ms: number, runId: string): void {
  const dir = ensureStateDir();
  writeFileSync(join(dir, 'started.json'), JSON.stringify({ startedAt: ms, runId }), { mode: 0o600 });
}

function readStarted(): { startedAt?: number; runId?: string } {
  const path = join(stateDir(), 'started.json');
  if (!existsSync(path)) return {};
  return JSON.parse(readFileSync(path, 'utf8')) as { startedAt?: number; runId?: string };
}

export function readRunStart(): number | undefined {
  return readStarted().startedAt;
}

/** The id of this run, written by global setup; workers read it to mark the users they create. */
export function readRunId(): string | undefined {
  return readStarted().runId;
}
