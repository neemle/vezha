import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { of } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { AgentComponent } from '../../features/agent/agent.component';
import { AGENT_RELEASE_SOURCE, releasesOfManifest } from './agent-releases.service';

/**
 * VEZHA-208 E-UX1 QA (attack on finding 8): a HOSTILE or broken manifest. The page must never build
 * a link or a command from anything but an agent file name, never run markup, never throw on a wrong
 * type, and stay usable under a huge list. `it.fails` marks a QA FINDING (see server-list.eux1-qa).
 */
const SIZE_OK = 10;

describe('releasesOfManifest under a hostile manifest', () => {
  it('drops markup, paths, traversal, control characters and look-alikes in file names', () => {
    const names = [
      'vezha-agent-linux-<img src=x onerror=alert(1)>',
      'vezha-agent-linux-x86_64"><script>alert(1)</script>',
      'vezha-agent-linux-x86_64\n',
      'vezha-agent-linux-x86_64\r\nX: y',
      'vezha-agent-linux-x86_64 ',
      ' vezha-agent-linux-x86_64',
      '../vezha-agent-linux-x86_64',
      'vezha-agent-linux-../../etc/passwd',
      'vezha-agent-linux-x86_64/../../x',
      'vezha-agent-linux-x86_64?evil=1',
      'vezha-agent-linux-x86_64#frag',
      'vezha-agent-linux-x86_64%00',
      'vezha-agent-linux-х86', // Cyrillic look-alike letters
      'vezha-agent-LINUX-x86_64',
      'vezha-agent-freebsd-x86_64',
      'javascript:alert(1)',
      '',
    ];
    const releases = releasesOfManifest({ artifacts: names.map((filename) => ({ filename, size: SIZE_OK })) });
    expect(releases.map((r) => r.filename)).toEqual([]);
  });

  it('every accepted file name yields a same-origin path made only of [a-z0-9_.-]', () => {
    const releases = releasesOfManifest({
      artifacts: [
        { filename: 'vezha-agent-linux-musl-x86_64', size: SIZE_OK },
        { filename: 'vezha-agent-windows-x86_64.exe', size: SIZE_OK },
        { filename: 'vezha-agent-linux-__proto__', size: SIZE_OK },
        { filename: 'vezha-agent-linux-constructor', size: SIZE_OK },
      ],
    });
    expect(releases).toHaveLength(4);
    for (const r of releases) {
      expect(r.url).toMatch(/^\/api\/downloads\/[a-z0-9_.-]+$/);
      expect(r.url.includes('..')).toBe(false);
    }
  });

  it('wrong types and shapes offer nothing and never throw', () => {
    const shapes: unknown[] = [
      null,
      undefined,
      42,
      'artifacts',
      [],
      {},
      { artifacts: null },
      { artifacts: 'x' },
      { artifacts: { length: 3, 0: { filename: 'vezha-agent-linux-x86_64' } } },
      { artifacts: [null, undefined, 1, 'x', [], { filename: 5 }, { filename: null }, { filename: {} }] },
      { artifacts: [{ filename: ['vezha-agent-linux-x86_64'] }] },
      { artifacts: [{ filename: { toString: () => 'vezha-agent-linux-x86_64' } }] },
    ];
    for (const shape of shapes) {
      expect(() => releasesOfManifest(shape), JSON.stringify(shape)).not.toThrow();
      expect(releasesOfManifest(shape), JSON.stringify(shape)).toEqual([]);
    }
  });

  it('a size that is not a plain non-negative number is "unknown", never a text in the page', () => {
    const odd = ['5', -1, Number.NaN, Number.POSITIVE_INFINITY, null, undefined, {}, [1], true, 1e400];
    for (const size of odd) {
      const [r] = releasesOfManifest({ artifacts: [{ filename: 'vezha-agent-linux-x86_64', size }] });
      expect(r.size, String(size)).toBeNull();
    }
  });

  it('duplicates are shown once', () => {
    const rows = Array.from({ length: 50 }, () => ({ filename: 'vezha-agent-linux-x86_64', size: 1 }));
    expect(releasesOfManifest({ artifacts: rows })).toHaveLength(1);
  });

  // QA-6: the file name pattern accepts `-musl-` and `-gnu-` builds of one architecture, but the label
  // an operator reads (and the `track` key of the install blocks) is "Linux x86_64" for both.
  it.fails('two builds of one platform and architecture carry different labels', () => {
    const releases = releasesOfManifest({
      artifacts: [
        { filename: 'vezha-agent-linux-musl-x86_64', size: 1 },
        { filename: 'vezha-agent-linux-gnu-x86_64', size: 1 },
      ],
    });
    expect(new Set(releases.map((r) => r.label)).size).toBe(2);
  });

  // QA-4: the architecture part of the name is OPEN (`[a-z0-9_]+?`), so a source that lists a hundred
  // thousand distinct architectures gets a hundred thousand download cards and install blocks.
  it.fails('a huge list of distinct valid names is bounded', () => {
    const rows = Array.from({ length: 100_000 }, (_, i) => ({ filename: `vezha-agent-linux-a${i}`, size: 1 }));
    expect(releasesOfManifest({ artifacts: rows }).length).toBeLessThanOrEqual(100);
  });
});

describe('the Install Agent page under a large or hostile release list', () => {
  let fixture: ComponentFixture<AgentComponent>;

  async function render(manifest: unknown): Promise<HTMLElement> {
    TestBed.configureTestingModule({
      imports: [AgentComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        { provide: AGENT_RELEASE_SOURCE, useValue: { list: () => of(releasesOfManifest(manifest)) } },
      ],
    });
    fixture = TestBed.createComponent(AgentComponent);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  }

  it('markup in names never becomes an element of the page', async () => {
    const el = await render({
      artifacts: [
        { filename: 'vezha-agent-linux-musl-x86_64', size: 5 },
        { filename: 'vezha-agent-linux-<img src=x onerror=alert(1)>', size: 5 },
      ],
    });
    expect(el.querySelector('img[src="x"]')).toBeNull();
    expect(el.querySelectorAll('[data-testid="download-card"]')).toHaveLength(1);
  });

  // jsdom, 4 CPUs under load: about 80 ms and 20 DOM nodes per release, linear (50: 4.1 s, 100: 6.9 s,
  // 200: 15.7 s measured), so a source with thousands of releases would freeze a real page as well
  it.each([20, 40])('measures: %i distinct architectures render (informational)', { timeout: 60_000 }, async (count) => {
    const rows = Array.from({ length: count }, (_, i) => ({ filename: `vezha-agent-linux-a${i}`, size: 1 }));
    const started = performance.now();
    const el = await render({ artifacts: rows });
    const ms = Math.round(performance.now() - started);
    const nodes = el.querySelectorAll('*').length;
    console.log(`QA-EUX1 agent page, ${count} releases: ${ms} ms, ${nodes} DOM nodes`);
    expect(el.querySelectorAll('[data-testid="download-card"]').length).toBe(count);
  });
});
