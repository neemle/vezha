import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { HttpErrorResponse } from '@angular/common/http';
import { Subject, of, throwError } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalModule, NzModalService } from 'ng-zorro-antd/modal';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { McpTokensCardComponent } from './mcp-tokens-card.component';
import { McpApiService } from '../../core/api/mcp-api.service';
import { ServerService } from '../../core/api/server.service';
import { McpTokenList, McpTokenSummary } from '../../core/models/mcp.model';
import { Server } from '../../core/models/server.model';
import { MyRole } from '../../core/utils/server-roles';
import en from '../../../../public/assets/i18n/en.json';
import uk from '../../../../public/assets/i18n/uk.json';

/**
 * VEZHA-25 A6 QA. Each case below pins ONE behaviour of the A6 token card found by the QA pass (the
 * finding id is in the name). QA-A6-02, 03 and 04 were expected-fail cases while their findings were
 * open; since the QA-fix batch they are normal cases that assert the fixed behaviour.
 */
describe('McpTokensCardComponent QA specs (VEZHA-25 A6)', () => {
  const OWNER: MyRole = { role: 'Owner', isPlatformAdmin: false };
  const servers = [{ id: 's1', name: 'web-01', alias: null, hostname: 'web-01.example.com' }] as unknown as Server[];

  const token = (over: Partial<McpTokenSummary> = {}): McpTokenSummary => ({
    id: 't1',
    name: 'ci-bot',
    prefix: 'vzm_Ab12Cd',
    level: 'read',
    servers: [{ serverId: 's1', level: 'read' }],
    createdBy: 'u1',
    createdAt: '2030-01-01T00:00:00Z',
    expiresAt: '2030-01-08T00:00:00Z',
    lastUsedAt: null,
    lastUsedIp: null,
    revokedAt: null,
    status: 'active',
    ...over,
  });
  const list = (tokens: McpTokenSummary[]): McpTokenList => ({
    tokens,
    activeCount: tokens.filter((t) => t.status === 'active').length,
    limit: 20,
  });

  let api: Record<string, ReturnType<typeof vi.fn>>;
  let fixture: ComponentFixture<McpTokensCardComponent>;

  async function settle(): Promise<void> {
    for (let i = 0; i < 3; i++) {
      fixture.detectChanges();
      await fixture.whenStable();
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
    fixture.detectChanges();
  }

  async function create(): Promise<McpTokensCardComponent> {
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
    fixture.componentRef.setInput('grantHolder', false);
    await settle();
    return fixture.componentInstance;
  }

  afterEach(() => {
    fixture?.destroy();
    document.body.querySelectorAll('.cdk-overlay-container, .ant-modal-root').forEach((n) => n.replaceChildren());
  });

  beforeEach(() => {
    api = {
      listTokens: vi.fn().mockReturnValue(of(list([token()]))),
      createToken: vi.fn(),
      revokeToken: vi.fn(),
      revokeAll: vi.fn(),
    };
  });

  // QA-A6-23 (pin; QA mutant QA9 SURVIVED the A6 suite): the double-submit guard of the mint lives in
  // `canCreate` (`!creating()`); nothing in the A6 spec called `submitCreate()` twice while a mint
  // was in flight. A second POST would mint a second token whose secret is shown over the first.
  it('QA-A6-23: a second submit while the mint is in flight sends nothing', async () => {
    const card = await create();
    card.openCreate();
    await settle();
    card.newName.set('ci');
    card.toggleServer('s1', true);
    const pending = new Subject<never>();
    api['createToken'].mockReturnValue(pending);
    card.submitCreate();
    card.submitCreate();
    card.submitCreate();
    await settle();
    expect(api['createToken']).toHaveBeenCalledTimes(1);
    expect(card.creating()).toBe(true);
    expect(card.canCreate()).toBe(false);
  });

  // QA-A6-26 (pin; QA mutants QA6 and QA8 survived): the component API holds its own guards, not only
  // the template's `@if`: Revoke all asks nothing of a caller who may not manage, and destroying the
  // card with the create dialog open closes that dialog.
  it('QA-A6-26: confirmRevokeAll opens no confirm for a caller who may not manage', async () => {
    const card = await create();
    const modal = TestBed.inject(NzModalService);
    const confirm = vi.spyOn(modal, 'confirm');
    fixture.componentRef.setInput('me', { role: 'Viewer', isPlatformAdmin: false } as MyRole);
    await settle();
    card.confirmRevokeAll();
    expect(card.canRevokeAll()).toBe(false);
    expect(confirm).not.toHaveBeenCalled();
  });

  it('QA-A6-27: destroying the card closes the create dialog it opened', async () => {
    const card = await create();
    card.openCreate();
    await settle();
    expect(card.createOpen()).toBe(true);
    fixture.destroy();
    expect(card.createOpen()).toBe(false);
  });

  // QA-A6-02: `load()` has no switchMap: two overlapping loads (a revoke refreshes the list while an
  // earlier refresh is still in flight) can answer out of order, and the OLDER answer wins: the
  // list shows a token as active that was just revoked (a security-relevant stale view).
  it('QA-A6-02: an older list answer arriving last does not replace a newer one', async () => {
    const card = await create();
    const first = new Subject<McpTokenList>();
    const second = new Subject<McpTokenList>();
    api['listTokens'].mockReturnValueOnce(first).mockReturnValueOnce(second);
    card.load(); // the slow refresh, started first
    card.load(); // the refresh after a revoke, started second
    second.next(list([token({ status: 'revoked', revokedAt: '2030-01-02T00:00:00Z' })]));
    second.complete();
    first.next(list([token({ status: 'active' })])); // the stale answer, arriving last
    first.complete();
    await settle();
    expect(card.list()?.tokens[0].status).toBe('revoked');
  });

  // QA-A6-03: MCP switched off (404 0x0010000F) while the create dialog is open: the card removes
  // itself, the dialog stays with its Create button enabled and NO message (nothing happens when the
  // person clicks); the dialog should close or say why.
  it('QA-A6-03: a 404 0x0010000F answer to the mint closes the create dialog or says why', async () => {
    const card = await create();
    card.openCreate();
    await settle();
    card.newName.set('ci');
    card.toggleServer('s1', true);
    api['createToken'].mockReturnValue(
      throwError(() => new HttpErrorResponse({ status: 404, error: { code: '0x0010000F', error: 'mcp is not enabled' } })),
    );
    card.submitCreate();
    await settle();
    expect(card.createOpen() === false || card.createError() !== '').toBe(true);
    // the fixed behaviour: the dialog says why, in our words, and cannot submit any more
    expect(card.createError()).toBe(en.mcp.error.mcpOff);
    expect(card.canCreate()).toBe(false);
  });

  // QA-A6-04: the name input carries maxlength="64", which counts UTF-16 units: a name of 64 astral
  // characters (64 code points, valid for the backend and for validateTokenName) cannot be typed or
  // pasted: the browser cuts it at 32, silently.
  it('QA-A6-04: the name input does not cut a valid 64 code point name', async () => {
    const card = await create();
    card.openCreate();
    await settle();
    const input = document.body.querySelector<HTMLInputElement>('.ant-modal input[name="name"]')!;
    const attr = input.getAttribute('maxlength');
    expect(attr).toBeNull();
  });
});
