/**
 * VEZHA-208 E-UX3 (mutant M8 of the E-UX2 QA): jsdom does not evaluate media queries, so no component test can
 * see the two breakpoints of the Servers table. They were measured in the built-in browser (899, 900, 901,
 * 1100 and 1101 px: the Hostname column goes at 900 and below, OS, IP, Status and Created at 1100 and below,
 * the page itself never scrolls sideways; `rust-backend/TESTING.md`, `## VEZHA-208 E-UX3`). This spec pins the
 * SOURCE of those rules, so moving a breakpoint (the QA moved 900 to 700 and nothing failed) or dropping a
 * column from a rule fails here. It reads the stylesheet text, it does not claim to render it.
 */
async function scss(): Promise<string> {
  const fs = (await import(/* @vite-ignore */ ['node', 'fs'].join(':'))) as {
    readFileSync(path: string, encoding: 'utf8'): string;
  };
  const cwd = (globalThis as unknown as { process: { cwd(): string } }).process.cwd();
  return fs.readFileSync(cwd + '/src/app/features/servers/server-list.component.scss', 'utf8').replace(/\/\/.*$/gm, '');
}

/** The selectors of the `@media (max-width: <px>px)` block, comma separated. */
function hiddenBy(text: string, px: number): string[] {
  const match = new RegExp('@media \\(max-width: ' + px + 'px\\)\\s*\\{([^{}]*\\{[^{}]*\\}[^{}]*)\\}').exec(text);
  if (!match) return [];
  const rule = /([^{}]+)\{([^{}]*)\}/.exec(match[1]);
  if (!rule || !/display:\s*none/.test(rule[2])) return [];
  return rule[1].split(',').map((s) => s.trim()).filter(Boolean);
}

describe('the responsive rules of the Servers table (VEZHA-208 E-UX3, source pin; measured in a browser)', () => {
  it('at 1100 px and below the Status and the secondary columns go', async () => {
    expect(hiddenBy(await scss(), 1100).sort()).toEqual(['.col-secondary', '.col-status']);
  });

  it('at 900 px and below the Hostname column goes too', async () => {
    expect(hiddenBy(await scss(), 900)).toEqual(['.col-hostname']);
  });

  it('the columns the rules name are the ones the template marks', async () => {
    const fs = (await import(/* @vite-ignore */ ['node', 'fs'].join(':'))) as {
      readFileSync(path: string, encoding: 'utf8'): string;
    };
    const cwd = (globalThis as unknown as { process: { cwd(): string } }).process.cwd();
    const html = fs.readFileSync(cwd + '/src/app/features/servers/server-list.component.html', 'utf8');
    for (const cls of ['col-hostname', 'col-secondary', 'col-status']) {
      expect(html).toContain('class="' + cls + '"');
    }
  });
});
