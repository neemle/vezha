import {
  OTP_ENV,
  enrolmentCommand,
  installCommand,
  posixQuote,
  powershellQuote,
  serviceCommand,
} from './enrolment-command';

/**
 * VEZHA-208 E-UX1 (e2e finding 8): the enrolment command follows the agent's CLI and never carries the
 * code in the deprecated `--otp` flag.
 * Planted failures: put `--otp` back into either shell; drop the quoting of the code; rename the
 * variable; change a flag name (the drift guard against `agent/src/main.rs` fails).
 */
const ENDPOINT = 'https://grpc.vezha.example';

describe('enrolmentCommand', () => {
  it('POSIX join: the code in VEZHA_OTP in front of the command, the CLI flags of the agent', () => {
    expect(
      enrolmentCommand({ target: { kind: 'join', clusterId: 'c-1' }, otp: '123456', endpoint: ENDPOINT }),
    ).toBe(
      [
        `VEZHA_OTP='123456' vezha-agent join \\`,
        '  --cluster-id c-1 \\',
        `  --endpoint ${ENDPOINT} \\`,
        `  --ingress-endpoint ${ENDPOINT}`,
      ].join('\n'),
    );
  });

  it('POSIX reconnect: --server-id instead of --cluster-id', () => {
    expect(
      enrolmentCommand({ target: { kind: 'reconnect', serverId: 's-1' }, otp: '654321', endpoint: ENDPOINT }),
    ).toBe(
      [
        `VEZHA_OTP='654321' vezha-agent reconnect \\`,
        '  --server-id s-1 \\',
        `  --endpoint ${ENDPOINT} \\`,
        `  --ingress-endpoint ${ENDPOINT}`,
      ].join('\n'),
    );
  });

  it('PowerShell join: the variable on its own line, backtick continuations, the .exe', () => {
    expect(
      enrolmentCommand({
        target: { kind: 'join', clusterId: '<CLUSTER_ID>' },
        otp: '<OTP>',
        endpoint: ENDPOINT,
        shell: 'powershell',
      }),
    ).toBe(
      [
        "$env:VEZHA_OTP = '<OTP>'",
        '.\\vezha-agent.exe join `',
        '  --cluster-id <CLUSTER_ID> `',
        `  --endpoint ${ENDPOINT} \``,
        `  --ingress-endpoint ${ENDPOINT}`,
        // E-UX2 (F-10): the session variable is removed again; a POSIX line needs no such step
        'Remove-Item Env:VEZHA_OTP',
      ].join('\n'),
    );
  });

  it('only the PowerShell form clears the variable (the POSIX prefix assignment never reaches the shell)', () => {
    const posix = enrolmentCommand({ target: { kind: 'join', clusterId: 'c' }, otp: '1', endpoint: ENDPOINT });
    expect(posix).not.toContain('Remove-Item');
    const ps = enrolmentCommand({
      target: { kind: 'reconnect', serverId: 's' },
      otp: '1',
      endpoint: ENDPOINT,
      shell: 'powershell',
    });
    expect(ps.split('\n').at(-1)).toBe('Remove-Item Env:VEZHA_OTP');
  });

  it('never uses the deprecated --otp flag, in any shell or for any target', () => {
    for (const shell of ['posix', 'powershell'] as const) {
      for (const target of [
        { kind: 'join', clusterId: 'c' } as const,
        { kind: 'reconnect', serverId: 's' } as const,
      ]) {
        const command = enrolmentCommand({ target, otp: '1', endpoint: ENDPOINT, shell });
        expect(command, `${shell} ${target.kind}`).not.toMatch(/--otp\b/);
        expect(command).toContain(OTP_ENV);
      }
    }
  });

  it('quotes the code so that it stays ONE word (a hostile value cannot add a command)', () => {
    const hostile = `1'; rm -rf ~; echo '`;
    const posix = enrolmentCommand({ target: { kind: 'join', clusterId: 'c' }, otp: hostile, endpoint: ENDPOINT });
    expect(posix.split('\n')[0]).toBe(`VEZHA_OTP='1'\\''; rm -rf ~; echo '\\''' vezha-agent join \\`);
    const ps = enrolmentCommand({
      target: { kind: 'join', clusterId: 'c' },
      otp: hostile,
      endpoint: ENDPOINT,
      shell: 'powershell',
    });
    expect(ps.split('\n')[0]).toBe(`$env:VEZHA_OTP = '1''; rm -rf ~; echo '''`);
  });
});

describe('quoting', () => {
  it('posixQuote and powershellQuote wrap and escape', () => {
    expect(posixQuote('abc')).toBe(`'abc'`);
    expect(posixQuote(`a'b`)).toBe(`'a'\\''b'`);
    expect(powershellQuote('abc')).toBe(`'abc'`);
    expect(powershellQuote(`a'b`)).toBe(`'a''b'`);
  });
});

describe('install and service commands', () => {
  it('POSIX: curl, chmod and mv of the file that exists', () => {
    expect(installCommand('posix', 'https://h/api/downloads/vezha-agent-linux-musl-x86_64', 'vezha-agent-linux-musl-x86_64')).toBe(
      [
        'curl -LO https://h/api/downloads/vezha-agent-linux-musl-x86_64',
        'chmod +x vezha-agent-linux-musl-x86_64',
        'sudo mv vezha-agent-linux-musl-x86_64 /usr/local/bin/vezha-agent',
      ].join('\n'),
    );
  });

  it('PowerShell: Invoke-WebRequest to vezha-agent.exe', () => {
    expect(installCommand('powershell', 'https://h/api/downloads/vezha-agent-windows-x86_64.exe', 'vezha-agent-windows-x86_64.exe')).toBe(
      'Invoke-WebRequest -Uri https://h/api/downloads/vezha-agent-windows-x86_64.exe -OutFile vezha-agent.exe',
    );
  });

  it('the service commands are the ones of the agent CLI', () => {
    expect(serviceCommand('posix')).toBe('sudo vezha-agent install\nsudo vezha-agent run');
    expect(serviceCommand('powershell')).toBe('.\\vezha-agent.exe install');
  });
});

// -- drift guard against the agent's CLI -------------------------------------------------------------

interface NodeFs {
  readFileSync(path: string, encoding: 'utf8'): string;
  existsSync(path: string): boolean;
}

describe('the commands match the agent CLI (drift guard)', () => {
  let main = '';
  let enrol = '';
  let available = false;

  beforeAll(async () => {
    const fs = (await import(/* @vite-ignore */ ['node', 'fs'].join(':'))) as NodeFs;
    const cwd = (globalThis as unknown as { process: { cwd(): string } }).process.cwd();
    const mainPath = `${cwd}/../agent/src/main.rs`;
    const enrolPath = `${cwd}/../agent/src/enrol.rs`;
    available = fs.existsSync(mainPath) && fs.existsSync(enrolPath);
    if (available) {
      main = fs.readFileSync(mainPath, 'utf8');
      enrol = fs.readFileSync(enrolPath, 'utf8');
    }
  });

  it('every flag the command uses is a flag of `join` / `reconnect`, and the variable is the one the agent reads', (ctx) => {
    if (!available) return ctx.skip();
    // clap derives the long flag from the field name: cluster_id -> --cluster-id
    for (const field of ['cluster_id', 'server_id', 'endpoint', 'ingress_endpoint']) {
      expect(main, field).toMatch(new RegExp(`\\b${field}: String`));
    }
    expect(enrol).toContain(`pub const OTP_ENV: &str = "${OTP_ENV}";`);
    // the flag the page used to show is still accepted, and still marked deprecated
    expect(main).toMatch(/DEPRECATED: the OTP code on the command line/);
  });
});
