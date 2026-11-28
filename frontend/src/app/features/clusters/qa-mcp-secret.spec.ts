import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { of } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalModule } from 'ng-zorro-antd/modal';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { McpTokensCardComponent } from './mcp-tokens-card.component';
import { McpApiService } from '../../core/api/mcp-api.service';
import { ServerService } from '../../core/api/server.service';
import { McpTokenList } from '../../core/models/mcp.model';
import { Server } from '../../core/models/server.model';
import { MyRole } from '../../core/utils/server-roles';
import en from '../../../../public/assets/i18n/en.json';
import uk from '../../../../public/assets/i18n/uk.json';

/**
 * VEZHA-25 A6 QA: the one-time secret dialog, attacked the way the A6 mutant M13 round showed the
 * suite can miss. The A6 spec clicks "the first `.ant-modal-wrap` of the body", which can be the
 * wrap of the create dialog that is still animating out; planting `nzMaskClosable: true` on the
 * secret dialog SURVIVED it (QA mutant QA3b). These cases click the wrap that holds the secret.
 */
describe('McpTokensCardComponent one-time secret dialog QA (VEZHA-25 A6)', () => {
  const SECRET = 'vzm_QaQa12' + 'Qa5ecretQa5ecretQa5ecretQa5ecretQa5ecret1';
  const OWNER: MyRole = { role: 'Owner', isPlatformAdmin: false };
  const servers = [{ id: 's1', name: 'web-01', alias: null, hostname: 'web-01.example.com' }] as unknown as Server[];
  const emptyList: McpTokenList = { tokens: [], activeCount: 0, limit: 20 };

  let fixture: ComponentFixture<McpTokensCardComponent>;
  let api: Record<string, ReturnType<typeof vi.fn>>;
  const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);

  async function settle(): Promise<void> {
    for (let i = 0; i < 4; i++) {
      fixture.detectChanges();
      await fixture.whenStable();
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
    fixture.detectChanges();
  }

  async function mint(): Promise<McpTokensCardComponent> {
    api = {
      listTokens: vi.fn().mockReturnValue(of(emptyList)),
      createToken: vi.fn().mockReturnValue(
        of({
          id: 't9', name: 'qa', token: SECRET, prefix: SECRET.slice(0, 10), level: 'read',
          serverIds: ['s1'], expiresAt: '2030-01-08T00:00:00Z', expiresInSeconds: 604800,
        }),
      ),
    };
    await TestBed.configureTestingModule({
      imports: [McpTokensCardComponent, TranslateModule.forRoot(), NzModalModule],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        { provide: McpApiService, useValue: api },
        { provide: ServerService, useValue: { getByCluster: vi.fn().mockReturnValue(of(servers)) } },
        { provide: NzMessageService, useValue: { success: vi.fn(), error: vi.fn() } },
      ],
    }).compileComponents();
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', en);
    translate.setTranslation('uk', uk);
    translate.use('en');
    fixture = TestBed.createComponent(McpTokensCardComponent);
    fixture.componentRef.setInput('clusterId', 'cluster-1');
    fixture.componentRef.setInput('me', OWNER);
    await settle();
    const card = fixture.componentInstance;
    card.openCreate();
    await settle();
    card.newName.set('qa');
    card.toggleServer('s1', true);
    card.submitCreate();
    await settle();
    return card;
  }

  afterEach(() => {
    fixture?.destroy();
    document.body.querySelectorAll('.cdk-overlay-container, .ant-modal-root').forEach((n) => n.replaceChildren());
  });

  it('QA-A6-05: a click on the backdrop of the secret dialog itself does not close it', async () => {
    const card = await mint();
    const wrap = q('mcp-secret')!.closest('.ant-modal-wrap') as HTMLElement;
    expect(wrap).not.toBeNull();
    wrap.click(); // target === currentTarget: what a real click on the dimmed area is
    await settle();
    expect(card.secret()).toBe(SECRET);
    expect(q('mcp-secret')).not.toBeNull();
  });

  it('QA-A6-06: Escape pressed on the secret dialog\'s own wrap does not close it (legacy keyCode and key)', async () => {
    const card = await mint();
    const wrap = q('mcp-secret')!.closest('.ant-modal-wrap') as HTMLElement;
    wrap.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', code: 'Escape', keyCode: 27, which: 27, bubbles: true }));
    await settle();
    expect(card.secret()).toBe(SECRET);
    expect(q('mcp-secret')).not.toBeNull();
  });

  it('QA-A6-07: the secret box is a read-only plain text field with autocomplete off (no password-manager capture)', async () => {
    await mint();
    const box = q('mcp-secret') as HTMLInputElement;
    expect(box.readOnly).toBe(true);
    expect(box.type).toBe('text');
    expect(box.getAttribute('autocomplete')).toBe('off');
    expect(box.getAttribute('spellcheck')).toBe('false');
  });
});
