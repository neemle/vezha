// A passive NATS tap: it subscribes to `>` (every subject, replies included) and looks at every payload
// that crosses the broker while the suite runs. A hand-rolled client of the text protocol (INFO,
// CONNECT, SUB, PING/PONG, MSG, HMSG), so the suite needs no NATS library.
//
// What it keeps: per message the subject and the size; a count of the messages whose payload holds any of
// the NEEDLES (the planted secrets) with the subject they were on; and, as a dump file for a post-mortem,
// the payloads up to a cap. Memory does not grow with the traffic.
import net from 'node:net';
import fs from 'node:fs';

/**
 * Is `needle` (bytes) in the payload as the NATS dump shows it? A command and its answer are a signed binary
 * envelope around JSON whose `req` / `output` are BASE64 of a protobuf message, so the file's bytes are not
 * a plain substring of the payload: every base64 run is decoded (and one more level inside it) and searched
 * as well. Without this the tap would miss exactly what it is there to see.
 */
export function visible(payload, needle) {
  if (payload.includes(needle)) return true;
  const runs = payload.toString('latin1').match(/[A-Za-z0-9+/_-]{16,}={0,2}/g) ?? [];
  for (const run of runs) {
    const bytes = Buffer.from(run, 'base64');
    if (bytes.includes(needle)) return true;
    for (const inner of bytes.toString('latin1').match(/[A-Za-z0-9+/]{16,}={0,2}/g) ?? []) {
      if (Buffer.from(inner, 'base64').includes(needle)) return true;
    }
  }
  return false;
}

export class NatsTap {
  constructor({ host, port = 4222, needles, dumpPath, dumpCap = 128 * 1024 * 1024 }) {
    Object.assign(this, { host, port, needles: needles.map((n) => ({ ...n, bytes: Buffer.from(n.value) })), dumpPath, dumpCap });
    this.messages = 0;
    this.bytes = 0;
    this.matches = []; // { needle, subject, size }
    this.written = 0;
    this.pending = Buffer.alloc(0);
    this.dump = dumpPath ? fs.createWriteStream(dumpPath) : null;
  }

  start() {
    return new Promise((resolve, reject) => {
      this.socket = net.connect(this.port, this.host);
      this.socket.on('error', reject);
      this.socket.on('data', (chunk) => this.feed(chunk));
      this.socket.once('connect', () => {
        this.socket.write('CONNECT {"verbose":false,"pedantic":false,"protocol":1,"headers":true,"name":"vezha-e2e-tap"}\r\nSUB > 1\r\nPING\r\n');
        resolve();
      });
    });
  }

  feed(chunk) {
    this.pending = Buffer.concat([this.pending, chunk]);
    for (;;) {
      const eol = this.pending.indexOf('\r\n');
      if (eol < 0) return;
      const line = this.pending.subarray(0, eol).toString('latin1');
      if (line.startsWith('MSG ') || line.startsWith('HMSG ')) {
        const parts = line.split(' ');
        const total = Number(parts[parts.length - 1]);
        const end = eol + 2 + total + 2;
        if (this.pending.length < end) return; // the payload has not all arrived
        const subject = parts[1];
        this.seen(subject, this.pending.subarray(eol + 2, eol + 2 + total));
        this.pending = this.pending.subarray(end);
      } else {
        if (line === 'PING') this.socket.write('PONG\r\n');
        this.pending = this.pending.subarray(eol + 2);
      }
    }
  }

  seen(subject, payload) {
    this.messages += 1;
    this.bytes += payload.length;
    for (const needle of this.needles) {
      if (visible(payload, needle.bytes)) this.matches.push({ needle: needle.name, subject, size: payload.length });
    }
    if (this.dump && this.written + payload.length < this.dumpCap) {
      this.dump.write(`\n--- ${subject} ${payload.length}\n`);
      this.dump.write(payload);
      this.written += payload.length;
    }
  }

  /** The matches for one needle since `mark` (an earlier `matches.length`). */
  matchesSince(mark, name) {
    return this.matches.slice(mark).filter((m) => m.needle === name);
  }

  stop() {
    this.socket?.destroy();
    return new Promise((resolve) => (this.dump ? this.dump.end(resolve) : resolve()));
  }
}
