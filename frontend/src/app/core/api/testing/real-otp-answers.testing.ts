/**
 * VEZHA-208 E-UX3 (Q2): the answers of the two code mints AS THE REAL BACKEND GIVES THEM, read from the
 * golden transcripts that the backend's database tier writes and checks against the real routes
 * (`rust-backend/crates/vezha-backend/snapshots/clusters_servers/`). Specs of the Servers page that need
 * the answer of a mint take it from here and never type the shape by hand: before E-UX3 every spec mocked
 * a reconnect answer WITH `serverId`, the real backend sent none, and the page drew a join command for a
 * reconnect code (refused by the enrolment service, `[0x000C0002]`) with every spec green.
 *
 * The transcripts redact values (`<ts>`, `<secret>`, `<server-web>`); the helper puts a realistic value in
 * each place and keeps the keys exactly as the backend writes them. A key renamed here would no longer be
 * the backend's: the backend's golden check fails first. This file uses no vitest global and no static
 * node import, so the application type-check accepts it (the same way as `auth.guard.spec.ts` reads a file).
 */
import type { OtpResponse } from '../../models/server.model';

/** What the reconnect transcript says for the server the page asked about (`<server-web>`). */
export const REDACTED_SERVER = '<server-web>';

const SNAPSHOTS = '/../rust-backend/crates/vezha-backend/snapshots/clusters_servers/';

export interface RealOtpAnswers {
  /** The body of the join transcript, values still redacted (what a contract check compares). */
  joinRaw: Record<string, unknown>;
  /** The body of the reconnect transcript, values still redacted. */
  reconnectRaw: Record<string, unknown>;
  /** The answer of `POST .../servers/generate-otp`, whole. */
  join(code?: string): OtpResponse;
  /** The answer of `POST .../servers/{id}/reconnect-otp`, whole, for the server the page asked about. */
  reconnect(serverId: string, code?: string): OtpResponse;
}

/** The JSON body of a transcript (`200 OK`, `content-type: application/json`, a blank line, the body). */
function bodyOf(text: string, name: string): Record<string, unknown> {
  const unified = text.replace(/\r\n/g, '\n');
  const start = unified.indexOf('\n\n{', unified.indexOf('content-type: application/json'));
  const end = unified.indexOf('\n}\n', start);
  if (start < 0 || end < 0) throw new Error('no JSON body in the transcript ' + name);
  return JSON.parse(unified.slice(start + 2, end + 2)) as Record<string, unknown>;
}

function filled(raw: Record<string, unknown>, code: string, serverId: string): OtpResponse {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(raw)) {
    if (value === '<secret>') out[key] = code;
    else if (value === '<ts>') out[key] = key === 'previousExpiresAt' ? '2026-12-05T10:05:00Z' : '2026-12-05T10:10:00Z';
    else if (value === REDACTED_SERVER) out[key] = serverId;
    else out[key] = value;
  }
  return out as unknown as OtpResponse;
}

export async function loadRealOtpAnswers(): Promise<RealOtpAnswers> {
  const fs = (await import(/* @vite-ignore */ ['node', 'fs'].join(':'))) as {
    readFileSync(path: string, encoding: 'utf8'): string;
  };
  const cwd = (globalThis as unknown as { process: { cwd(): string } }).process.cwd();
  const read = (name: string) => bodyOf(fs.readFileSync(cwd + SNAPSHOTS + name + '.snap', 'utf8'), name);
  const joinRaw = read('generate_join_otp_as_owner');
  const reconnectRaw = read('generate_reconnect_otp_as_owner');
  return {
    joinRaw,
    reconnectRaw,
    join: (code = 'ABCDEF123456') => filled(joinRaw, code, ''),
    reconnect: (serverId, code = 'ABCDEF123456') => filled(reconnectRaw, code, serverId),
  };
}
