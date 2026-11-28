import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { McpServerCardComponent } from './mcp-server-card.component';
import { McpApiService } from '../../core/api/mcp-api.service';
import { McpProbeResult, McpServerSettings } from '../../core/models/mcp.model';
import { MyRole } from '../../core/utils/server-roles';
import en from '../../../../public/assets/i18n/en.json';
import uk from '../../../../public/assets/i18n/uk.json';

/**
 * VEZHA-25 A6 QA-fix batch: the per-server card after the fixes of QA-A6-F10 (probe fallback, "No
 * roots", the stale save error), F11 (legends are CSS: the markup is unchanged) and F12 (the warning
 * for a root of `/`, which is a hint and never blocks).
 */
describe('McpServerCardComponent QA-fix batch (VEZHA-25 A6)', () => {
  const OWNER: MyRole = { role: 'Owner', isPlatformAdmin: false };
  const settings: McpServerSettings = {
    serverId: 's1', serverName: 'web-01', mode: 'read', effectiveMode: 'read', fullUntil: null, fullActive: false,
    roots: ['/srv/www'], updatedAt: null, updatedBy: null, agentCapable: true, identityVerified: true, platformPaused: false,
  };
  const probe = (over: Partial<McpProbeResult>): McpProbeResult => ({
    serverId: 's1', reachable: true, state: 'ok', reason: null, rootCount: 1, maxReadBytes: 1, maxListEntries: 1,
    platformSupported: true, capabilities: [], ...over,
  });

  let fixture: ComponentFixture<McpServerCardComponent>;
  let api: Record<string, ReturnType<typeof vi.fn>>;
  const el = () => fixture.nativeElement as HTMLElement;
  const q = (id: string) => el().querySelector<HTMLElement>(`[data-testid="${id}"]`);
  async function settle(): Promise<void> {
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
  }
  async function type(text: string): Promise<void> {
    const box = el().querySelector<HTMLTextAreaElement>('textarea')!;
    box.value = text;
    box.dispatchEvent(new Event('input'));
    await settle();
  }

  async function create(lang: 'en' | 'uk' = 'en', initial: McpServerSettings = settings): Promise<McpServerCardComponent> {
    api = { getServerSettings: vi.fn().mockReturnValue(of(initial)), putServerSettings: vi.fn(), probe: vi.fn() };
    await TestBed.configureTestingModule({
      imports: [McpServerCardComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        { provide: McpApiService, useValue: api },
        { provide: NzMessageService, useValue: { success: vi.fn(), error: vi.fn() } },
      ],
    }).compileComponents();
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', en);
    translate.setTranslation('uk', uk);
    translate.use(lang);
    fixture = TestBed.createComponent(McpServerCardComponent);
    fixture.componentRef.setInput('clusterId', 'c1');
    fixture.componentRef.setInput('serverId', 's1');
    fixture.componentRef.setInput('me', OWNER);
    await settle();
    return fixture.componentInstance;
  }

  describe('QA-A6-F12: a root of "/"', () => {
    it('shows the warning in en and in uk, and does NOT block the save', async () => {
      const card = await create();
      await type('/');
      expect(q('mcp-roots-fsroot')!.textContent).toContain(en.mcp.server.rootsFsRoot);
      expect(q('mcp-roots-fsroot')!.getAttribute('role')).toBe('note');
      expect(card.canSave()).toBe(true);
      expect(card.rootsParse().error).toBeNull();
    });

    it('the Ukrainian text in uk', async () => {
      await create('uk');
      await type('/srv\n/');
      expect(q('mcp-roots-fsroot')!.textContent).toContain(uk.mcp.server.rootsFsRoot);
    });

    it('the spellings of the file system root ("//", "/.", "///") warn too; a folder does not', async () => {
      await create();
      for (const spelling of ['//', '/.', '///', '/./']) {
        await type(spelling);
        expect(q('mcp-roots-fsroot'), spelling).not.toBeNull();
      }
      await type('/srv/www\n/var/log');
      expect(q('mcp-roots-fsroot')).toBeNull();
    });

    it('the save request carries the root as typed after the backend rule: ["/"] (nothing is blocked client-side)', async () => {
      const card = await create();
      api['putServerSettings'].mockReturnValue(of({ ...settings, roots: ['/'] }));
      await type('/');
      card.save();
      await settle();
      expect(api['putServerSettings']).toHaveBeenCalledWith('c1', 's1', { mode: 'read', roots: ['/'] });
    });
  });

  describe('QA-A6-F10', () => {
    it('an unknown probe state reads one localized sentence in en and in uk, never a key or the raw state', async () => {
      for (const [lang, tree] of [['en', en], ['uk', uk]] as const) {
        TestBed.resetTestingModule();
        const card = await create(lang);
        api['probe'].mockReturnValue(of(probe({ state: 'martian' as McpProbeResult['state'] })));
        card.runProbe();
        await settle();
        const text = q('mcp-probe-result')!.textContent!;
        expect(text).toContain(tree.mcp.probe.stateOther);
        expect(text).not.toContain('mcp.probe');
        expect(text).not.toContain('martian');
        fixture.destroy();
      }
    });

    it('a known probe state keeps its own sentence', async () => {
      const card = await create();
      api['probe'].mockReturnValue(of(probe({ state: 'disabled' })));
      card.runProbe();
      await settle();
      expect(q('mcp-probe-result')!.textContent).toContain(en.mcp.probe.state.disabled);
      expect(q('mcp-probe-result')!.textContent).not.toContain(en.mcp.probe.stateOther);
    });

    it('"No roots" shows for a blank editor and only then', async () => {
      await create();
      await type('');
      expect(el().querySelector('.mcp-roots strong')?.textContent).toContain(en.mcp.server.rootsEmpty);
      await type('   \n  ');
      expect(el().querySelector('.mcp-roots strong')).not.toBeNull();
      await type('/srv');
      expect(el().querySelector('.mcp-roots strong')).toBeNull();
      await type('relative');
      expect(q('mcp-roots-error')).not.toBeNull();
      expect(el().querySelector('.mcp-roots strong')).toBeNull();
    });

    it('a failed save message is gone after the next edit of the roots, of the time box and of the name', async () => {
      const card = await create();
      api['putServerSettings'].mockReturnValue(
        throwError(() => new HttpErrorResponse({ status: 0, error: null })),
      );
      await type('/srv/other');
      card.save();
      await settle();
      expect(q('mcp-save-error')!.textContent).toContain(en.mcp.error.network);
      await type('/srv/other2');
      expect(q('mcp-save-error')).toBeNull();
      card.saveError.set('again');
      card.onFullInput();
      expect(card.saveError()).toBe('');
    });
  });

  describe('QA-A6-F05 on the server card', () => {
    it('a 404 with no code on the probe reads our "not found" text, not the backend sentence', async () => {
      const card = await create();
      api['probe'].mockReturnValue(
        throwError(() => new HttpErrorResponse({ status: 404, error: { error: 'No such thing, says the backend' } })),
      );
      card.runProbe();
      await settle();
      expect(q('mcp-probe-error')!.textContent).toContain(en.mcp.error.notFound);
      expect(el().textContent).not.toContain('says the backend');
    });
  });
});
