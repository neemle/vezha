/**
 * VEZHA-23 frontend fix batch, independent QA: the npm audit gate of `.github/workflows/ci.yml`.
 *
 * Mutation runs showed that nothing noticed a weakened gate: `scripts/ci/check-ci-guards.sh` and
 * `verify-action-pins.sh` stay green when the step is changed back to `--audit-level=critical`, loses
 * `--omit=dev`, or is replaced by `true`. This spec reads the workflow (the `test-frontend` job of
 * CI runs it with the repository checked out, working directory `frontend/`) and requires an
 * `npm audit` step that fails on High: `--omit=dev` (or `--production`), a level of `low`, `moderate`
 * or `high` (never `critical`, never absent), no `|| true`, no `continue-on-error`.
 *
 * Where only `frontend/` is mounted (a container for the SPA alone) the file does not exist and
 * the tests that need it are skipped; the scanner tests below always run.
 */

// a module (not a global script): the helpers below share names with those of xss-sinks.spec.ts
export {};

interface NodeFs {
  existsSync(path: string): boolean;
  readFileSync(path: string, encoding: 'utf8'): string;
}

function cwd(): string {
  return (globalThis as unknown as { process: { cwd(): string } }).process.cwd();
}

async function loadFs(): Promise<NodeFs> {
  return (await import(/* @vite-ignore */ ['node', 'fs'].join(':'))) as NodeFs;
}

/** Problems of the `npm audit` steps of a workflow text; an empty list means a gate that fails on High. */
function auditGateProblems(workflow: string): string[] {
  const lines = workflow.split('\n').filter((l) => !/^\s*#/.test(l));
  const steps = lines
    .map((l, i) => ({ l, i }))
    .filter(({ l }) => /^\s*-?\s*run:\s*.*\bnpm\s+audit\b/.test(l));
  if (steps.length === 0) return ['no `npm audit` step in the workflow'];
  const problems: string[] = [];
  const gate = steps.filter(({ l }) => /frontend/.test(l));
  if (gate.length !== 1) problems.push(`expected exactly one frontend npm audit step, found ${gate.length}`);
  for (const { l, i } of gate) {
    const cmd = l.replace(/^\s*-?\s*run:\s*/, '');
    if (!/--omit=dev\b|--production\b|--only=prod/.test(cmd)) problems.push('the gate does not omit dev dependencies');
    const level = /--audit-level[= ](\w+)/.exec(cmd)?.[1];
    if (!level) problems.push('the gate has no --audit-level (default is low: noisy, and it can be dropped silently)');
    else if (!['low', 'moderate', 'high'].includes(level)) problems.push(`the gate level is "${level}": a High advisory would pass`);
    if (/\|\|\s*(true|:|exit\s+0)/.test(cmd) || /;\s*(true|exit\s+0)/.test(cmd)) problems.push('the gate cannot fail (`|| true`)');
    if (/(^|\s)(true|:)(\s|$)/.test(cmd) && !/npm\s+audit/.test(cmd)) problems.push('the step does not run npm audit');
    // a continue-on-error key on the same step (the lines right above or below, same indent block)
    const near = lines.slice(Math.max(0, i - 3), i + 4).join('\n');
    if (/continue-on-error:\s*true/.test(near)) problems.push('continue-on-error next to the gate');
  }
  return problems;
}

describe('VEZHA-23 frontend QA: the npm audit gate of the CI workflow', () => {
  it('ci.yml runs `npm audit --omit=dev` at a level of high or lower, and cannot pass by construction', async ({ skip }) => {
    const fs = await loadFs();
    const path = `${cwd()}/../.github/workflows/ci.yml`;
    // reported as SKIPPED (visible in the summary), never as a silent pass
    if (!fs.existsSync(path)) skip();
    expect(auditGateProblems(fs.readFileSync(path, 'utf8'))).toEqual([]);
  });

  it('the scanner accepts the committed form and flags each weakening', () => {
    const wrap = (run: string, extra = '') => `jobs:\n  audit-node:\n    steps:\n      - run: ${run}\n${extra}`;
    expect(auditGateProblems(wrap('cd frontend && npm audit --omit=dev --audit-level=high'))).toEqual([]);
    expect(auditGateProblems(wrap('cd frontend && npm audit --omit=dev --audit-level=moderate'))).toEqual([]);
    const bad: [string, string][] = [
      ['cd frontend && npm audit --omit=dev --audit-level=critical', 'level'],
      ['cd frontend && npm audit --audit-level=high', 'dev'],
      ['cd frontend && npm audit --omit=dev', 'level'],
      ['cd frontend && npm audit --omit=dev --audit-level=high || true', 'cannot fail'],
      ['true', 'no `npm audit`'],
      ['cd backend && npm audit --omit=dev --audit-level=high', 'exactly one'],
      ['cd frontend && npm audit --omit=dev --audit-level=none', 'level'],
    ];
    for (const [run, word] of bad) {
      const problems = auditGateProblems(wrap(run));
      expect(problems.length, run).toBeGreaterThan(0);
      expect(problems.join(' | '), run).toContain(word);
    }
    // a commented-out gate is no gate
    expect(auditGateProblems('      # - run: cd frontend && npm audit --omit=dev --audit-level=high\n      - run: true')).not.toEqual([]);
    // continue-on-error next to the gate
    expect(
      auditGateProblems(
        '      - run: cd frontend && npm audit --omit=dev --audit-level=high\n        continue-on-error: true',
      ),
    ).not.toEqual([]);
  });
});
