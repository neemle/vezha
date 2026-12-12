import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ComponentRef, provideZonelessChangeDetection, signal } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideRouter } from '@angular/router';
import { TranslateModule } from '@ngx-translate/core';
import { IngestStateComponent } from './ingest-state.component';
import { AuthService } from '../../../core/auth/auth.service';
import type { Server } from '../../../core/models/server.model';
import en from '../../../../../public/assets/i18n/en.json';
import uk from '../../../../../public/assets/i18n/uk.json';

/**
 * VEZHA-208 E-UX2: the tag for the two new states (F-6 owner blocked, F-11 licence unknown), and the
 * texts of the E-UX1 QA findings F-4 (no claim that the agent is online or connected: the page has no
 * such data) and F-10 (the VEZHA_OTP note does not overclaim, and says to clear it).
 * Planted failures: owner-blocked drawn green; unknown drawn green or as a licence claim; a text that
 * says "the agent is online"; the note without the history, the PowerShell session or the clearing.
 */
const base: Server = {
  id: 'srv-1',
  clusterId: 'clu-1',
  name: 'web-02',
  hostname: 'web-02.example.com',
  os: 'Linux',
  pinnedIp: null,
  platformPaused: false,
  ingestMode: 'Active',
  createdAt: '2026-12-05T00:00:00Z',
  effectiveLicenseLevel: '',
  alias: null,
  agentVersion: '0.2.0',
  latestAgentVersion: '0.2.0',
  arch: 'x86_64',
  lastIp: null,
};

describe('IngestStateComponent, E-UX2', () => {
  let fixture: ComponentFixture<IngestStateComponent>;
  let ref: ComponentRef<IngestStateComponent>;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [IngestStateComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideRouter([]),
        { provide: AuthService, useValue: { isPlatformAdmin: signal(false) } },
      ],
    }).compileComponents();
    fixture = TestBed.createComponent(IngestStateComponent);
    ref = fixture.componentRef;
  });

  function draw(server: Partial<Server>): HTMLElement {
    ref.setInput('server', { ...base, ...server });
    ref.setInput('showLink', true);
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  }

  const tag = (el: HTMLElement) => el.querySelector('nz-tag') as HTMLElement;

  it('a server of a blocked owner is a red "refused" tag with a warning icon and no licences link', () => {
    const el = draw({ ingestBlockedReason: 'ownerBlocked' });
    expect(el.querySelector('[data-ingest-kind]')!.getAttribute('data-ingest-kind')).toBe('ownerBlocked');
    expect(tag(el).textContent).toContain('servers.ingestState.ownerBlocked');
    expect(tag(el).classList.contains('ant-tag-green')).toBe(false);
    expect(tag(el).classList.contains('ant-tag-red')).toBe(true);
    expect(el.querySelector('[nz-icon]')).not.toBeNull();
    expect(el.querySelector('[data-testid="licences-link"]')).toBeNull();
    expect(tag(el).getAttribute('title')).toBe('servers.ingestState.ownerBlockedHint');
  });

  it('a server whose licence could not be read is a plain "status unknown" tag: not green, not a licence claim', () => {
    const el = draw({ ingestBlockedReason: 'licenceUnknown' });
    expect(el.querySelector('[data-ingest-kind]')!.getAttribute('data-ingest-kind')).toBe('unknown');
    expect(tag(el).textContent).toContain('servers.ingestState.unknown');
    for (const colour of ['green', 'orange', 'red']) {
      expect(tag(el).classList.contains(`ant-tag-${colour}`), colour).toBe(false);
    }
    expect(el.querySelector('[data-testid="licences-link"]')).toBeNull();
  });

  it('the new states have their labels and hints in English and Ukrainian', () => {
    for (const lang of [en, uk]) {
      const texts = lang.servers.ingestState as Record<string, string>;
      for (const kind of ['ownerBlocked', 'unknown']) {
        expect(texts[kind], kind).toBeTruthy();
        expect(texts[`${kind}Hint`], `${kind}Hint`).toBeTruthy();
      }
    }
    expect(en.servers.licenceRequired.ended).toBeTruthy();
    expect(uk.servers.licenceRequired.ended).toBeTruthy();
    expect(en.servers.replacingCode).toBeTruthy();
    expect(uk.servers.replacingCode).toBeTruthy();
  });
});

/** A word from its Unicode code points (the spec has no raw non-ASCII letter). */
const cyr = (...codes: number[]): string => String.fromCharCode(...codes);

describe('texts of the E-UX1 QA findings', () => {
  /** The strings that talk about the agent of a licence-less server. */
  const claimTexts = (lang: {
    servers: {
      ingestState: { licenceRequiredHint: string };
      licenceRequired: { title: string; body: string };
    };
    liveView: { licenceRequiredHint: string };
  }): string[] => [
    lang.servers.ingestState.licenceRequiredHint,
    lang.servers.licenceRequired.title,
    lang.servers.licenceRequired.body,
    lang.liveView.licenceRequiredHint,
  ];

  it('F-4: no text says the agent is online or connected (the page has no such data)', () => {
    for (const text of claimTexts(en)) {
      expect(text, text).not.toMatch(/\bis (online|connected)\b/i);
      expect(text, text).not.toMatch(/\bonline\b/i);
    }
    for (const text of claimTexts(uk)) {
      // "online" and "connected" (the stems), built from code points: no raw non-ASCII letter outside uk.json
      expect(text, text).not.toContain(cyr(0x43e, 0x43d, 0x43b, 0x430, 0x439, 0x43d));
      expect(text, text).not.toContain(cyr(0x43f, 0x456, 0x434, 0x43a, 0x43b, 0x44e, 0x447, 0x435, 0x43d));
    }
    // the claim about the agent that remains is conditional
    expect(en.servers.licenceRequired.body).toMatch(/\bIf the agent is running\b/);
  });

  it('F-10: the VEZHA_OTP note says what it protects and what it does not, and says to clear it', () => {
    const note = en.agent.otpEnvNote;
    expect(note).toContain('VEZHA_OTP');
    expect(note).toMatch(/process list/);
    expect(note).toMatch(/shell history keeps/);
    expect(note).toMatch(/PowerShell/);
    expect(note).toMatch(/removed/);
    expect(note).toMatch(/10 minutes/);
    // it must not promise that the code stays out of the history
    expect(note).not.toMatch(/not (show|appear|stored|kept|saved)[^.]*history/i);
    const ukNote = uk.agent.otpEnvNote;
    expect(ukNote).toContain('VEZHA_OTP');
    expect(ukNote).toContain(cyr(0x456, 0x441, 0x442, 0x43e, 0x440, 0x456)); // "history" (stem)
    expect(ukNote).toMatch(/PowerShell/);
    expect(ukNote).toContain(cyr(0x432, 0x438, 0x434, 0x430, 0x43b)); // "remove" (stem)
  });
});

// -- F-11: the dark theme's red tag text reaches 7:1 -------------------------------------------------
// The computed colours cannot be measured in jsdom (the theme sheets are not loaded), so the source is
// read: the rule must exist for both red kinds and its colour must reach 7:1 over the dark red fill the
// browser pass measured (rgb(42, 18, 21)); the old default (#e84749) measured 4.54:1.

interface NodeFs {
  readFileSync(path: string, encoding: 'utf8'): string;
}

function luminance(hex: string): number {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
  const lin = (v: number): number => (v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4));
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}

function contrast(a: string, b: string): number {
  const [x, y] = [luminance(a), luminance(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
}

describe('the dark theme red tags (E-UX2, F-11)', () => {
  const darkRedFill = '#2a1215'; // rgb(42, 18, 21), measured in the browser

  it('the default red text is the 4.54:1 the QA measured, the replacement reaches 7:1', () => {
    expect(contrast('#e84749', darkRedFill)).toBeLessThan(4.6);
    expect(contrast('#ff8583', darkRedFill)).toBeGreaterThanOrEqual(7);
  });

  it('the tag and the page both carry the replacement colour for the dark theme', async () => {
    const fs = (await import(/* @vite-ignore */ ['node', 'fs'].join(':'))) as NodeFs;
    const cwd = (globalThis as unknown as { process: { cwd(): string } }).process.cwd();
    const tag = fs.readFileSync(`${cwd}/src/app/shared/components/ingest-state/ingest-state.component.scss`, 'utf8');
    const page = fs.readFileSync(`${cwd}/src/app/features/servers/server-list.component.scss`, 'utf8');
    const dark = tag.slice(tag.indexOf("html[data-theme='dark']"));
    expect(dark).toContain("data-ingest-kind='platformPaused'");
    expect(dark).toContain("data-ingest-kind='ownerBlocked'");
    expect(dark).toContain('#ff8583');
    expect(page).toMatch(/html\[data-theme='dark'\]\) nz-tag\.ant-tag-red \{\s*color: #ff8583;/);
  });
});
