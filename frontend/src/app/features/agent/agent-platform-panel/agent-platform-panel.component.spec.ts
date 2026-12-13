import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ComponentRef, provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { NzMessageService } from 'ng-zorro-antd/message';
import { TranslateModule } from '@ngx-translate/core';
import { AgentPlatformPanelComponent } from './agent-platform-panel.component';
import { releasesOfManifest, type AgentPlatform } from '../../../core/api/agent-releases.service';

/**
 * VEZHA-208 E-UX1 (e2e finding 8), one platform tab: the commands are built from the releases the
 * server has, per shell, with the agent's current enrolment command (the code in VEZHA_OTP).
 * Planted failures: Windows gets POSIX commands; the install block of a file that is not there; the
 * enrolment step disappears when there is no download; `--otp` returns; the copy button copies
 * something other than what is shown.
 */
const ENDPOINT = 'https://grpc.vezha.example';
const ORIGIN = 'https://app.vezha.example';

describe('AgentPlatformPanelComponent', () => {
  let fixture: ComponentFixture<AgentPlatformPanelComponent>;
  let ref: ComponentRef<AgentPlatformPanelComponent>;
  let message: { success: ReturnType<typeof vi.fn>; error: ReturnType<typeof vi.fn> };

  beforeEach(async () => {
    message = { success: vi.fn(), error: vi.fn() };
    await TestBed.configureTestingModule({
      imports: [AgentPlatformPanelComponent, TranslateModule.forRoot()],
      providers: [provideZonelessChangeDetection(), provideAnimationsAsync(), { provide: NzMessageService, useValue: message }],
    }).compileComponents();
    fixture = TestBed.createComponent(AgentPlatformPanelComponent);
    ref = fixture.componentRef;
  });

  function draw(platform: AgentPlatform, ...files: string[]): HTMLElement {
    ref.setInput('platform', platform);
    ref.setInput('releases', releasesOfManifest({ artifacts: files.map((filename) => ({ filename, size: 1 })) }));
    ref.setInput('endpoint', ENDPOINT);
    ref.setInput('origin', ORIGIN);
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  }

  const text = (el: HTMLElement, id: string): string[] =>
    Array.from(el.querySelectorAll(`[data-testid="${id}"]`)).map((n) => n.textContent ?? '');

  it('Linux with its build: curl, chmod and mv of that file, then enrolment and service', () => {
    const el = draw('linux', 'vezha-agent-linux-musl-x86_64');
    expect(text(el, 'install-command')).toEqual([
      [
        `curl -LO ${ORIGIN}/api/downloads/vezha-agent-linux-musl-x86_64`,
        'chmod +x vezha-agent-linux-musl-x86_64',
        'sudo mv vezha-agent-linux-musl-x86_64 /usr/local/bin/vezha-agent',
      ].join('\n'),
    ]);
    expect(text(el, 'enrol-command')).toEqual([
      [
        "VEZHA_OTP='<OTP>' vezha-agent join \\",
        '  --cluster-id <CLUSTER_ID> \\',
        `  --endpoint ${ENDPOINT} \\`,
        `  --ingress-endpoint ${ENDPOINT}`,
      ].join('\n'),
    ]);
    expect(text(el, 'service-command')).toEqual(['sudo vezha-agent install\nsudo vezha-agent run']);
    expect(el.querySelector('[data-testid="not-available-note"]')).toBeNull();
  });

  it('Windows gets PowerShell: Invoke-WebRequest, $env:VEZHA_OTP, backticks, the .exe', () => {
    const el = draw('windows', 'vezha-agent-windows-x86_64.exe');
    expect(text(el, 'install-command')).toEqual([
      `Invoke-WebRequest -Uri ${ORIGIN}/api/downloads/vezha-agent-windows-x86_64.exe -OutFile vezha-agent.exe`,
    ]);
    const enrol = text(el, 'enrol-command')[0];
    expect(enrol.split('\n')[0]).toBe("$env:VEZHA_OTP = '<OTP>'");
    expect(enrol).toContain('.\\vezha-agent.exe join `');
    expect(enrol).not.toContain('\\\n');
    expect(text(el, 'service-command')).toEqual(['.\\vezha-agent.exe install']);
  });

  it('macOS with both builds shows one install block per architecture, each with its own file', () => {
    const el = draw('macos', 'vezha-agent-macos-aarch64', 'vezha-agent-macos-x86_64');
    const blocks = text(el, 'install-command');
    expect(blocks).toHaveLength(2);
    expect(blocks[0]).toContain('vezha-agent-macos-aarch64');
    expect(blocks[0]).not.toContain('x86_64');
    expect(blocks[1]).toContain('vezha-agent-macos-x86_64');
    // the blocks are labelled so the operator can pick
    const labels = Array.from(el.querySelectorAll('.arch-label')).map((n) => n.textContent);
    expect(labels).toEqual(['macOS Apple Silicon', 'macOS Intel']);
  });

  it('a platform with a single build has no architecture heading', () => {
    expect(draw('linux', 'vezha-agent-linux-musl-x86_64').querySelector('.arch-label')).toBeNull();
  });

  it('a platform with no build says so, has no install block, and keeps the enrolment and service steps', () => {
    const el = draw('macos');
    expect(el.querySelector('[data-testid="not-available-note"]')).not.toBeNull();
    expect(text(el, 'install-command')).toEqual([]);
    expect(text(el, 'enrol-command')).toHaveLength(1);
    expect(text(el, 'service-command')).toHaveLength(1);
  });

  it('never shows the deprecated --otp flag, on any platform, with or without a build', () => {
    for (const [platform, files] of [
      ['linux', ['vezha-agent-linux-musl-x86_64']],
      ['macos', []],
      ['windows', ['vezha-agent-windows-x86_64.exe']],
    ] as const) {
      expect(draw(platform, ...files).textContent, platform).not.toMatch(/--otp(\s|<|$)/);
    }
  });

  it('Copy copies exactly the command that is shown, and says so', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText } });
    try {
      const el = draw('linux', 'vezha-agent-linux-musl-x86_64');
      const buttons = el.querySelectorAll<HTMLButtonElement>('.copy-btn');
      expect(buttons).toHaveLength(3);
      buttons[1].click();
      await fixture.whenStable();
      expect(writeText).toHaveBeenCalledWith(text(el, 'enrol-command')[0]);
      expect(message.success).toHaveBeenCalledTimes(1);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('a refused clipboard is an error message, not a silent success', async () => {
    vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText: vi.fn().mockRejectedValue(new Error('denied')) } });
    try {
      const el = draw('linux', 'vezha-agent-linux-musl-x86_64');
      el.querySelector<HTMLButtonElement>('.copy-btn')!.click();
      await fixture.whenStable();
      expect(message.error).toHaveBeenCalledTimes(1);
      expect(message.success).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
