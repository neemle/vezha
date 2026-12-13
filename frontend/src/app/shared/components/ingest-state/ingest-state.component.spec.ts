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
 * VEZHA-208 E-UX1 (e2e finding 6): a server without a licence is online with `ingestMode: Active`,
 * but its agent sends nothing. The tag must not look "Active"; it says so and links to the licences.
 * Planted failures: draw the licence-less server green; show the link on every kind; send a non-admin
 * to the admin page (a 403 for them); lose the warning icon; leave a state without its hint text.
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

describe('IngestStateComponent', () => {
  let fixture: ComponentFixture<IngestStateComponent>;
  let ref: ComponentRef<IngestStateComponent>;
  const admin = signal(false);

  beforeEach(async () => {
    admin.set(false);
    await TestBed.configureTestingModule({
      imports: [IngestStateComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideRouter([]),
        { provide: AuthService, useValue: { isPlatformAdmin: admin } },
      ],
    }).compileComponents();
    fixture = TestBed.createComponent(IngestStateComponent);
    ref = fixture.componentRef;
  });

  function draw(server: Partial<Server>, showLink = false): HTMLElement {
    ref.setInput('server', { ...base, ...server });
    ref.setInput('showLink', showLink);
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  }

  const tag = (el: HTMLElement) => el.querySelector('nz-tag') as HTMLElement;

  it('a licensed server is a green "ingesting" tag with no warning and no link', () => {
    const el = draw({});
    expect(el.querySelector('[data-ingest-kind]')!.getAttribute('data-ingest-kind')).toBe('ingesting');
    expect(tag(el).textContent).toContain('servers.ingestState.ingesting');
    expect(tag(el).classList.contains('ant-tag-green')).toBe(true);
    expect(el.querySelector('[nz-icon]')).toBeNull();
    expect(el.querySelector('[data-testid="licences-link"]')).toBeNull();
  });

  it('a server with no licence is NOT green: an orange "licence required - not ingesting" with a warning icon', () => {
    const el = draw({ ingestBlockedReason: 'licenceRequired' });
    expect(el.querySelector('[data-ingest-kind]')!.getAttribute('data-ingest-kind')).toBe('licenceRequired');
    expect(tag(el).textContent).toContain('servers.ingestState.licenceRequired');
    expect(tag(el).textContent).not.toContain('servers.ingestState.ingesting');
    expect(tag(el).classList.contains('ant-tag-green')).toBe(false);
    expect(tag(el).classList.contains('ant-tag-orange')).toBe(true);
    expect(el.querySelector('[nz-icon]')).not.toBeNull();
    expect(tag(el).getAttribute('title')).toBe('servers.ingestState.licenceRequiredHint');
  });

  it('a paused server is red, a server set to Ignore is orange; neither is green', () => {
    const paused = draw({ platformPaused: true });
    expect(tag(paused).classList.contains('ant-tag-red')).toBe(true);
    expect(tag(paused).textContent).toContain('servers.ingestState.platformPaused');
    const ignored = draw({ platformPaused: false, ingestMode: 'Ignore' });
    expect(tag(ignored).classList.contains('ant-tag-orange')).toBe(true);
    expect(tag(ignored).textContent).toContain('servers.ingestState.ignored');
  });

  it('the licences link appears only for "licence required", and only when asked for', () => {
    expect(draw({ ingestBlockedReason: 'licenceRequired' }, false).querySelector('[data-testid="licences-link"]')).toBeNull();
    expect(draw({ ingestBlockedReason: 'licenceRequired' }, true).querySelector('[data-testid="licences-link"]')).not.toBeNull();
    for (const other of [{}, { platformPaused: true }, { ingestMode: 'Ignore' }]) {
      expect(draw(other, true).querySelector('[data-testid="licences-link"]'), JSON.stringify(other)).toBeNull();
    }
  });

  it('a platform admin goes to the admin licences of the server; everyone else to the server page', () => {
    const forEveryone = draw({ ingestBlockedReason: 'licenceRequired' }, true).querySelector('[data-testid="licences-link"]')!;
    expect(forEveryone.getAttribute('href')).toBe('/clusters/clu-1/servers/srv-1');
    admin.set(true);
    fixture.detectChanges();
    expect(forEveryone.getAttribute('href')).toBe('/admin/servers/srv-1/licenses');
  });

  it('every state has its label and hint in English and Ukrainian', () => {
    for (const lang of [en, uk]) {
      const texts = lang.servers.ingestState as Record<string, string>;
      for (const kind of ['ingesting', 'licenceRequired', 'platformPaused', 'ignored']) {
        expect(texts[kind], kind).toBeTruthy();
        expect(texts[`${kind}Hint`], `${kind}Hint`).toBeTruthy();
      }
      expect(texts['licencesLink']).toBeTruthy();
    }
    // the English label says what is wrong, not only the state of the row
    expect(en.servers.ingestState.licenceRequired).toMatch(/licence required/i);
    expect(en.servers.ingestState.licenceRequired).toMatch(/not ingesting/i);
    expect(en.servers.ingestState.licenceRequired).not.toMatch(/\bactive\b/i);
  });
});
