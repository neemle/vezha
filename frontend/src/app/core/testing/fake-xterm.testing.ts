/**
 * The xterm stand-in of the terminal specs, and the one recorder of the terminals it made.
 *
 * xterm needs a real layout engine, so the specs that mount `TerminalComponent` or
 * `ContainerExecComponent` replace the `@xterm/xterm` and `@xterm/addon-fit` modules with this
 * pair. It lives in ONE module on purpose: the Angular unit-test builder runs vitest with
 * `isolate: false`, so every spec file of a worker shares one module registry, and a component
 * is evaluated once, by the first spec that imports it, with whatever `@xterm/xterm` that spec
 * had mocked (or the real one, when that spec did not mock it). A spec that carried its own
 * `FakeTerminal` and its own instance list saw an empty list whenever another spec of the same
 * worker had imported the component first: `terminal.reconnect.spec.ts` failed 16 of 16 tests
 * in a one-worker run in path order, because `terminal.component.spec.ts` (real xterm) ran
 * first. With one shared class and one shared list, whichever spec comes first binds the same
 * recorder, and every spec reads the terminals from the same place.
 *
 * Every spec that mounts a component which imports xterm (or lazy-loads its route, which
 * evaluates the component) must mock both modules with this file, and must clear
 * `made.terminals` in its `beforeEach`:
 *
 *     vi.mock('@xterm/xterm', async () => (await import('../../core/testing/fake-xterm.testing')).fakeXtermModule);
 *     vi.mock('@xterm/addon-fit', async () => (await import('../../core/testing/fake-xterm.testing')).fakeFitAddonModule);
 *
 * This file uses no vitest global, so the application type-check, which includes every
 * non-spec file, accepts it.
 */
export class FakeTerminal {
  options: Record<string, unknown>;
  rows = 24;
  cols = 80;
  written: string[] = [];
  resetCount = 0;
  disposed = false;
  buffer: { active: { cursorY: number; type?: string } } = { active: { cursorY: 3 } };

  constructor(options: Record<string, unknown>) {
    this.options = options;
    made.terminals.push(this);
  }

  loadAddon(): void {}
  open(): void {}
  onData(): void {}
  write(data: string | Uint8Array): void {
    this.written.push(typeof data === 'string' ? data : `<${data.byteLength} bytes>`);
  }
  reset(): void {
    this.resetCount += 1;
  }
  dispose(): void {
    this.disposed = true;
  }
}

class FakeFitAddon {
  fit(): void {}
}

/** The terminals the components made, in creation order. Clear it in `beforeEach`. */
export const made: { terminals: FakeTerminal[] } = { terminals: [] };

/** The shape of the `@xterm/xterm` exports the views use. */
export const fakeXtermModule = { Terminal: FakeTerminal };

/** The shape of the `@xterm/addon-fit` exports the views use. */
export const fakeFitAddonModule = { FitAddon: FakeFitAddon };
