import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { Subject, of, throwError } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { AgentComponent } from './agent.component';
import {
  AGENT_RELEASE_SOURCE,
  releasesOfManifest,
  type AgentRelease,
} from '../../core/api/agent-releases.service';

/**
 * VEZHA-208 E-UX1 (e2e finding 8): the Install Agent page offers only the downloads the server
 * has (it asks a release source, it has no list of its own), says "not available" for the rest, and
 * shows the agent's current enrolment command, never `--otp`.
 *
 * Planted failures: restore a hard-coded list of four files; draw a card for a platform without a
 * release; put `--otp` back into a command; fall back to a list when the source fails; make the
 * source's `list()` the only thing the page cannot be fed by.
 */
const ALL = [
  'vezha-agent-linux-musl-x86_64',
  'vezha-agent-macos-aarch64',
  'vezha-agent-macos-x86_64',
  'vezha-agent-windows-x86_64.exe',
];

function releases(...names: string[]): AgentRelease[] {
  return releasesOfManifest({ artifacts: names.map((filename) => ({ filename, size: 10 })) });
}

describe('AgentComponent (the Install Agent page)', () => {
  let fixture: ComponentFixture<AgentComponent>;
  let source: { list: ReturnType<typeof vi.fn> };
  let userAgent: string;

  async function render(): Promise<HTMLElement> {
    fixture = TestBed.createComponent(AgentComponent);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  }

  beforeEach(() => {
    userAgent = 'Mozilla/5.0 (X11; Linux x86_64)';
    vi.spyOn(navigator, 'userAgent', 'get').mockImplementation(() => userAgent);
    source = { list: vi.fn() };
    TestBed.configureTestingModule({
      imports: [AgentComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        { provide: AGENT_RELEASE_SOURCE, useValue: source },
      ],
    });
  });

  afterEach(() => vi.restoreAllMocks());

  const cards = (el: HTMLElement) => Array.from(el.querySelectorAll('[data-testid="download-card"]'));
  const hrefs = (el: HTMLElement) =>
    Array.from(el.querySelectorAll<HTMLAnchorElement>('[data-testid="download-card"] a')).map((a) => a.getAttribute('href'));
  const unavailable = (el: HTMLElement) =>
    Array.from(el.querySelectorAll('[data-testid="unavailable-card"]')).map((c) => c.getAttribute('data-platform'));

  it('shows a loading state until the source answers, and offers nothing meanwhile', async () => {
    const pending = new Subject<AgentRelease[]>();
    source.list.mockReturnValue(pending);
    const el = await render();
    expect(el.querySelector('app-loading-spinner')).not.toBeNull();
    expect(cards(el)).toHaveLength(0);
    expect(unavailable(el)).toHaveLength(0);
    pending.next(releases(ALL[0]));
    pending.complete();
    fixture.detectChanges();
    expect(el.querySelector('app-loading-spinner')).toBeNull();
    expect(cards(el)).toHaveLength(1);
  });

  it('with every file present: one card and one working link per file, no "not available"', async () => {
    source.list.mockReturnValue(of(releases(...ALL)));
    const el = await render();
    expect(hrefs(el)).toEqual(ALL.map((name) => `/api/downloads/${name}`));
    expect(unavailable(el)).toEqual([]);
    expect(el.querySelector('[data-testid="no-downloads"]')).toBeNull();
  });

  it('offers only the file the server has; the other platforms say "not available" and have no link', async () => {
    source.list.mockReturnValue(of(releases('vezha-agent-linux-musl-x86_64')));
    const el = await render();
    expect(hrefs(el)).toEqual(['/api/downloads/vezha-agent-linux-musl-x86_64']);
    expect(unavailable(el)).toEqual(['macos', 'windows']);
    const text = el.textContent ?? '';
    for (const gone of ALL.slice(1)) expect(text).not.toContain(gone);
  });

  it('a Mac with only the Apple Silicon build gets one card for macOS, and the Intel build is not invented', async () => {
    source.list.mockReturnValue(of(releases('vezha-agent-macos-aarch64')));
    const el = await render();
    expect(hrefs(el)).toEqual(['/api/downloads/vezha-agent-macos-aarch64']);
    expect(unavailable(el)).toEqual(['linux', 'windows']);
    expect(el.textContent).not.toContain('vezha-agent-macos-x86_64');
  });

  it('a server with no binary at all says so, offers no download, and still shows the enrolment steps', async () => {
    source.list.mockReturnValue(of([]));
    const el = await render();
    expect(el.querySelector('[data-testid="no-downloads"]')).not.toBeNull();
    expect(cards(el)).toHaveLength(0);
    expect(unavailable(el)).toEqual(['linux', 'macos', 'windows']);
    expect(el.querySelector('[data-testid="not-available-note"]')).not.toBeNull();
    expect(el.querySelector('[data-testid="enrol-command"]')).not.toBeNull();
    expect(el.querySelector('[data-testid="install-command"]')).toBeNull();
  });

  it('a source that fails says so with a Retry, offers nothing, and Retry asks again', async () => {
    source.list.mockReturnValueOnce(throwError(() => new Error('down')));
    const el = await render();
    expect(el.querySelector('[data-testid="downloads-failed"]')).not.toBeNull();
    expect(cards(el)).toHaveLength(0);
    expect(unavailable(el)).toHaveLength(0);
    source.list.mockReturnValue(of(releases(ALL[3])));
    el.querySelector<HTMLButtonElement>('[data-testid="downloads-retry"]')!.click();
    await fixture.whenStable();
    fixture.detectChanges();
    expect(source.list).toHaveBeenCalledTimes(2);
    expect(el.querySelector('[data-testid="downloads-failed"]')).toBeNull();
    expect(hrefs(el)).toEqual(['/api/downloads/vezha-agent-windows-x86_64.exe']);
  });

  it('the recommended card is the one of the detected platform; a detected platform without a build says so', async () => {
    userAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)';
    source.list.mockReturnValue(of(releases(ALL[0], ALL[3])));
    let el = await render();
    expect(el.querySelectorAll('[data-testid="download-card"].recommended')).toHaveLength(1);
    expect(el.querySelector('[data-testid="download-card"].recommended')!.textContent).toContain('Windows x86_64');
    expect(el.querySelector('[data-testid="detected-unavailable"]')).toBeNull();

    TestBed.resetTestingModule();
    userAgent = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15)';
    TestBed.configureTestingModule({
      imports: [AgentComponent, TranslateModule.forRoot()],
      providers: [provideZonelessChangeDetection(), provideAnimationsAsync(), { provide: AGENT_RELEASE_SOURCE, useValue: source }],
    });
    el = await render();
    expect(el.querySelector('[data-testid="detected-unavailable"]')).not.toBeNull();
    expect(el.querySelectorAll('[data-testid="download-card"].recommended')).toHaveLength(0);
  });

  it('the page of a server with the Linux build shows the install commands of THAT file, and never --otp', async () => {
    source.list.mockReturnValue(of(releases('vezha-agent-linux-musl-x86_64')));
    const el = await render();
    const install = el.querySelector('[data-testid="install-command"]')!.textContent ?? '';
    expect(install).toContain(`curl -LO ${window.location.origin}/api/downloads/vezha-agent-linux-musl-x86_64`);
    const enrol = el.querySelector('[data-testid="enrol-command"]')!.textContent ?? '';
    expect(enrol).toContain("VEZHA_OTP='<OTP>' vezha-agent join");
    expect(enrol).toContain('--cluster-id <CLUSTER_ID>');
    expect(enrol).toContain('--ingress-endpoint');
    expect(el.textContent).not.toMatch(/--otp(\s|<|$)/);
    expect(el.querySelector('[data-testid="service-command"]')!.textContent).toContain('sudo vezha-agent install');
  });

  it('is fed by whatever source the token provides: a list of releases that no server file name could produce', async () => {
    source.list.mockReturnValue(of(releases('vezha-agent-linux-gnu-riscv64')));
    const el = await render();
    expect(hrefs(el)).toEqual(['/api/downloads/vezha-agent-linux-gnu-riscv64']);
    expect(el.textContent).toContain('Linux riscv64');
  });
});
