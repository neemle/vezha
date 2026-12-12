/**
 * VEZHA-208 E-UX1 (e2e finding 8): the command that enrols an agent, built from the agent's own CLI
 * (`vezha-agent join --cluster-id ... --endpoint ... --ingress-endpoint ...`, `vezha-agent reconnect
 * --server-id ...`). The one-time code is NOT a flag: `--otp` is DEPRECATED in the agent (a code on the
 * command line is visible in the process list and the shell history of every local user); the supported
 * sources are the `VEZHA_OTP` environment variable, `--otp-stdin` and `--otp-file`. The commands here use
 * the environment variable, set for this one command only.
 */

/** The shell the command is for: a POSIX shell (Linux, macOS) or PowerShell (Windows). */
export type ShellKind = 'posix' | 'powershell';

export type EnrolmentTarget =
  | { kind: 'join'; clusterId: string }
  | { kind: 'reconnect'; serverId: string };

export interface EnrolmentCommandInput {
  target: EnrolmentTarget;
  /** The one-time code, or a placeholder such as `<OTP>` on a page that has no code. */
  otp: string;
  /** Used for `--endpoint` and `--ingress-endpoint` (one source for the Agent page and the server list). */
  endpoint: string;
  shell?: ShellKind;
}

/** The name of the environment variable the agent reads the code from (`enrol::OTP_ENV` of the agent). */
export const OTP_ENV = 'VEZHA_OTP';

/** A value as ONE single-quoted word of a POSIX shell (a `'` inside closes, escapes and reopens the quote). */
export function posixQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

/** A value as ONE single-quoted string of PowerShell (a `'` inside is doubled). */
export function powershellQuote(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

/** The enrolment command, as shown to the operator and copied by the Copy button. */
export function enrolmentCommand(input: EnrolmentCommandInput): string {
  const powershell = input.shell === 'powershell';
  const continuation = powershell ? ' `' : ' \\';
  const binary = powershell ? '.\\vezha-agent.exe' : 'vezha-agent';
  const verb = input.target.kind === 'join' ? 'join' : 'reconnect';
  const subject =
    input.target.kind === 'join'
      ? `--cluster-id ${input.target.clusterId}`
      : `--server-id ${input.target.serverId}`;
  const args = [subject, `--endpoint ${input.endpoint}`, `--ingress-endpoint ${input.endpoint}`];
  const lines: string[] = [];
  if (powershell) {
    lines.push(`$env:${OTP_ENV} = ${powershellQuote(input.otp)}`);
    lines.push(`${binary} ${verb}${continuation}`);
  } else {
    lines.push(`${OTP_ENV}=${posixQuote(input.otp)} ${binary} ${verb}${continuation}`);
  }
  args.forEach((arg, index) => {
    lines.push(`  ${arg}${index < args.length - 1 ? continuation : ''}`);
  });
  if (powershell) {
    // VEZHA-208 E-UX2 (F-10): `$env:` stays in the session and is inherited by every child process
    // until it is removed; the POSIX form sets the variable for that one command only
    lines.push(`Remove-Item Env:${OTP_ENV}`);
  }
  return lines.join('\n');
}

/** The commands that fetch and install the downloaded file, per shell. */
export function installCommand(shell: ShellKind, url: string, filename: string): string {
  if (shell === 'powershell') {
    return `Invoke-WebRequest -Uri ${url} -OutFile vezha-agent.exe`;
  }
  return [
    `curl -LO ${url}`,
    `chmod +x ${filename}`,
    `sudo mv ${filename} /usr/local/bin/vezha-agent`,
  ].join('\n');
}

/** The commands that install the agent as a system service and start it, per shell. */
export function serviceCommand(shell: ShellKind): string {
  return shell === 'powershell'
    ? '.\\vezha-agent.exe install'
    : ['sudo vezha-agent install', 'sudo vezha-agent run'].join('\n');
}
