import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { Subject, of } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { McpServerCardComponent } from './mcp-server-card.component';
import { McpApiService } from '../../core/api/mcp-api.service';
import { McpProbeResult, McpServerSettings } from '../../core/models/mcp.model';
import { MyRole } from '../../core/utils/server-roles';
import en from '../../../../public/assets/i18n/en.json';
import uk from '../../../../public/assets/i18n/uk.json';

/**
 * VEZHA-25 A6 QA: holes of the per-server card. `it.fails` cases PASS while the hole is open and
 * turn RED when it is fixed (then turn them into `it`).
 */
describe('McpServerCardComponent QA holes (VEZHA-25 A6)', () => {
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

  async function create(lang: 'en' | 'uk' = 'en'): Promise<McpServerCardComponent> {
    api = { getServerSettings: vi.fn().mockReturnValue(of(settings)), putServerSettings: vi.fn(), probe: vi.fn() };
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

  // QA-A6-24 (pin): a second save while the first is in flight sends nothing (the guard is `!saving()`
  // inside `canSave`, which `save()` re-checks).
  it('QA-A6-24: a second save while one is in flight sends nothing', async () => {
    const card = await create();
    const box = el().querySelector<HTMLTextAreaElement>('textarea')!;
    box.value = '/srv/other';
    box.dispatchEvent(new Event('input'));
    await settle();
    const pending = new Subject<McpServerSettings>();
    api['putServerSettings'].mockReturnValue(pending);
    card.save();
    card.save();
    card.save();
    await settle();
    expect(api['putServerSettings']).toHaveBeenCalledTimes(1);
  });

  // QA-A6-14: a probe state the SPA does not know (the backend adds one) renders the raw i18n key.
  it.fails('QA-A6-14: an unknown probe state does not show a raw i18n key', async () => {
    const card = await create();
    api['probe'].mockReturnValue(of(probe({ state: 'martian' as McpProbeResult['state'] })));
    card.runProbe();
    await settle();
    expect(q('mcp-probe-result')!.textContent).not.toMatch(/mcp\.probe\.state\./);
  });

  // QA-A6-15: with an invalid root the editor says "No roots: no file access." while the box is full
  // of text (the parse stops at the first refusal, so the list is empty): misleading next to the error.
  it.fails('QA-A6-15: no "No roots" message is shown while a root is being refused', async () => {
    await create();
    const box = el().querySelector<HTMLTextAreaElement>('textarea')!;
    box.value = 'relative/path';
    box.dispatchEvent(new Event('input'));
    await settle();
    expect(q('mcp-roots-error')).not.toBeNull();
    expect(el().querySelector('.mcp-roots strong')).toBeNull();
  });

  // QA-A6-16: a failed save leaves its red message on screen while the person keeps editing the
  // roots (or picks another mode): it is cleared only by chooseMode() or a new save.
  it.fails('QA-A6-16: editing the roots clears the previous save error', async () => {
    const card = await create();
    card.saveError.set('The server could not be reached.');
    const box = el().querySelector<HTMLTextAreaElement>('textarea')!;
    box.value = '/srv/other';
    box.dispatchEvent(new Event('input'));
    await settle();
    expect(card.saveError()).toBe('');
  });

  // QA-A6-17: the root "/" (the whole file system) is accepted with no extra word of warning: the
  // backend allows it (the diff marks it as widening), the UI offers it as one more line.
  it('QA-A6-17 (pin): the root "/" parses to ["/"] and is saveable; no warning exists to assert', async () => {
    const card = await create();
    const box = el().querySelector<HTMLTextAreaElement>('textarea')!;
    box.value = '/';
    box.dispatchEvent(new Event('input'));
    await settle();
    expect(card.rootsParse().roots).toEqual(['/']);
    expect(card.canSave()).toBe(true);
  });
});
