import { enrolmentCommand, posixQuote, powershellQuote } from './enrolment-command';

/**
 * VEZHA-208 E-UX1 QA: the enrolment command is run by a real POSIX shell with hostile codes: the
 * code must reach the program as ONE word, byte for byte, and nothing else may run.
 * (PowerShell is not available in the container: its quoting is checked against the language rules
 * in the cases below, not run.)
 */
type Fs = {
  spawnSync(
    cmd: string,
    args: string[],
    opts: { encoding: 'utf8' },
  ): { status: number | null; stdout: string; stderr: string };
};

async function loadChildProcess(): Promise<Fs | null> {
  try {
    const mod = (await import(/* @vite-ignore */ ['node', 'child_process'].join(':'))) as unknown as Fs;
    return typeof mod.spawnSync === 'function' ? mod : null;
  } catch {
    return null;
  }
}

const HOSTILE = [
  "a'b",
  "'; echo PWNED; '",
  '$(echo PWNED)',
  '`echo PWNED`',
  '"; echo PWNED; "',
  'a b  c',
  'a\nb',
  'a\\b',
  '*',
  '$HOME',
  '${IFS}',
  '-n',
  '--help',
  '‘x’',
  '',
  '!!',
  '#',
  'x; y',
  'a|b&c>d',
];

describe('the POSIX enrolment command run by a real shell', () => {
  it.each(HOSTILE)('hostile code %j reaches the agent as one word and runs nothing', async (code) => {
    const cp = await loadChildProcess();
    if (cp === null) return; // no child_process in this runner: nothing to check
    const command = enrolmentCommand({
      target: { kind: 'join', clusterId: 'c-1' },
      otp: code,
      endpoint: 'https://grpc.example.test',
    });
    // `vezha-agent` becomes a function that prints what it was given: the environment variable and each argument
    const script = [
      'vezha-agent() { printf "OTP=[%s]\\n" "$VEZHA_OTP"; for a in "$@"; do printf "ARG=[%s]\\n" "$a"; done; }',
      command,
    ].join('\n');
    const run = cp.spawnSync('bash', ['-c', script], { encoding: 'utf8' });
    expect(run.stderr).toBe('');
    expect(run.stdout).not.toContain('PWNED\n');
    const printed = run.stdout.split('\nARG=')[0];
    expect(printed).toBe(`OTP=[${code}]`);
    expect(run.stdout).toContain('ARG=[join]');
    expect(run.stdout).toContain('ARG=[--cluster-id]');
  });

  it('the code never appears as an argument of the program (only in the environment)', async () => {
    const cp = await loadChildProcess();
    if (cp === null) return;
    const command = enrolmentCommand({
      target: { kind: 'reconnect', serverId: 's-1' },
      otp: '918273',
      endpoint: 'https://grpc.example.test',
    });
    const script = [
      'vezha-agent() { for a in "$@"; do printf "ARG=[%s]\\n" "$a"; done; }',
      command,
    ].join('\n');
    const run = cp.spawnSync('bash', ['-c', script], { encoding: 'utf8' });
    expect(run.stdout).not.toContain('918273');
  });
});

describe('PowerShell quoting', () => {
  it('doubles the ASCII single quote', () => {
    expect(powershellQuote("a'b")).toBe("'a''b'");
  });

  // QA-5: PowerShell treats the typographic single quotes U+2018, U+2019, U+201A, U+201B as quote
  // characters too, so a value holding one closes the string. The code is server-generated digits
  // today, so this cannot be reached with a real code; it matters for a code from a hostile source.
  it.fails('a typographic single quote cannot close the string', () => {
    const quoted = powershellQuote('x’; calc; ‘');
    expect(quoted).not.toMatch(/[‘’‚‛]/);
  });

  it('the POSIX quote of a quote is the closing-escaping-reopening form', () => {
    expect(posixQuote("a'b")).toBe(`'a'\\''b'`);
  });
});
