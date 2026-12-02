import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { HttpErrorResponse } from '@angular/common/http';
import { Subject, of, throwError } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalModule } from 'ng-zorro-antd/modal';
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
 * VEZHA-25 A6 QA-fix batch: the token card after the fixes of QA-A6-F01 (the table scrolls inside
 * its own box), F04 (the refresh control), F07 (no UTF-16 `maxlength`), F11 (the dialogs have an
 * accessible name) and the clipboard paths that the real browser could not exercise (F13).
 */
describe('McpTokensCardComponent QA-fix batch (VEZHA-25 A6)', () => {
  const SECRET = 'vzm_QaFx12' + 'Qa5ecretQa5ecretQa5ecretQa5ecretQa5ecret1';
  const OWNER: MyRole = { role: 'Owner', isPlatformAdmin: false };
  const servers = [{ id: 's1', name: 'web-01', alias: null, hostname: 'web-01.example.com' }] as unknown as Server[];
  const token = (over: Partial<McpTokenSummary> = {}): McpTokenSummary => ({
    id: 't1', name: 'ci-bot', prefix: 'vzm_Ab12Cd', level: 'read', servers: [{ serverId: 's1', level: 'read' }],
    createdBy: 'u1', createdAt: '2030-01-01T00:00:00Z', expiresAt: '2030-01-08T00:00:00Z', lastUsedAt: null,
    lastUsedIp: null, revokedAt: null, status: 'active', ...over,
  });
  const list = (tokens: McpTokenSummary[]): McpTokenList => ({
    tokens, activeCount: tokens.filter((t) => t.status === 'active').length, limit: 20,
  });

  let fixture: ComponentFixture<McpTokensCardComponent>;
  let api: Record<string, ReturnType<typeof vi.fn>>;
  let clipboard: { writeText: ReturnType<typeof vi.fn> } | undefined;
  // The runner shares one jsdom across the spec files of a worker (isolate: false): put
  // navigator.clipboard back, or the non-writable one defined here leaks into other files.
  let originalClipboard: PropertyDescriptor | undefined;
  const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);

  async function settle(): Promise<void> {
    for (let i = 0; i < 4; i++) {
      fixture.detectChanges();
      await fixture.whenStable();
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
    fixture.detectChanges();
  }

  async function create(lang: 'en' | 'uk' = 'en'): Promise<McpTokensCardComponent> {
    api = {
      listTokens: vi.fn().mockReturnValue(of(list([token()]))),
      createToken: vi.fn().mockReturnValue(
        of({
          id: 't9', name: 'qa', token: SECRET, prefix: SECRET.slice(0, 10), level: 'read',
          serverIds: ['s1'], expiresAt: '2030-01-08T00:00:00Z', expiresInSeconds: 604800,
        }),
      ),
      revokeToken: vi.fn(),
      revokeAll: vi.fn(),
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
    translate.use(lang);
    fixture = TestBed.createComponent(McpTokensCardComponent);
    fixture.componentRef.setInput('clusterId', 'cluster-1');
    fixture.componentRef.setInput('me', OWNER);
    await settle();
    return fixture.componentInstance;
  }

  async function mint(card: McpTokensCardComponent): Promise<void> {
    card.openCreate();
    await settle();
    card.newName.set('qa');
    card.toggleServer('s1', true);
    card.submitCreate();
    await settle();
  }

  beforeEach(() => {
    clipboard = { writeText: vi.fn().mockResolvedValue(undefined) };
    originalClipboard = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
    Object.defineProperty(navigator, 'clipboard', { value: clipboard, configurable: true });
  });

  afterEach(() => {
    if (originalClipboard) Object.defineProperty(navigator, 'clipboard', originalClipboard);
    else Reflect.deleteProperty(navigator, 'clipboard');
    fixture?.destroy();
    document.body.querySelectorAll('.cdk-overlay-container, .ant-modal-root').forEach((n) => n.replaceChildren());
  });

  describe('QA-A6-F01: the table scrolls inside its own box', () => {
    it('the table sits in a focusable, named scroll region, and the Status and Revoke cells are inside it', async () => {
      await create();
      const scroll = q('mcp-table-scroll')!;
      expect(scroll).not.toBeNull();
      expect(scroll.getAttribute('role')).toBe('region');
      expect(scroll.getAttribute('tabindex')).toBe('0');
      expect(scroll.getAttribute('aria-label')).toBe(en.mcp.tokens.title);
      expect(scroll.querySelector('table')).not.toBeNull();
      expect(scroll.querySelector('[data-testid="mcp-revoke"]')).not.toBeNull();
      expect(scroll.querySelector('nz-tag')).not.toBeNull();
    });

    it('the region is named in Ukrainian in uk', async () => {
      await create('uk');
      expect(q('mcp-table-scroll')!.getAttribute('aria-label')).toBe(uk.mcp.tokens.title);
    });
  });

  describe('QA-A6-F04: the refresh control', () => {
    it('is an icon button with an accessible name in en and uk, and it reloads the list', async () => {
      await create();
      const button = q('mcp-refresh') as HTMLButtonElement;
      expect(button.getAttribute('aria-label')).toBe(en.mcp.tokens.refresh);
      expect(button.textContent?.trim()).toBe('');
      expect(api['listTokens']).toHaveBeenCalledTimes(1);
      button.click();
      await settle();
      expect(api['listTokens']).toHaveBeenCalledTimes(2);
    });

    it('is named in Ukrainian in uk', async () => {
      await create('uk');
      expect(q('mcp-refresh')!.getAttribute('aria-label')).toBe(uk.mcp.tokens.refresh);
    });

    it('a refresh that answers after a newer one does not bring a stale list back (also from the button)', async () => {
      await create();
      const slow = new Subject<McpTokenList>();
      api['listTokens'].mockReturnValueOnce(slow).mockReturnValueOnce(of(list([token({ status: 'revoked', revokedAt: '2030-01-02T00:00:00Z' })])));
      (q('mcp-refresh') as HTMLButtonElement).click();
      (q('mcp-refresh') as HTMLButtonElement).click();
      await settle();
      slow.next(list([token({ status: 'active' })]));
      slow.complete();
      await settle();
      expect(fixture.componentInstance.list()?.tokens[0].status).toBe('revoked');
    });

    it('a failed refresh shows our text and a later one recovers (the pipeline survives an error)', async () => {
      const card = await create();
      api['listTokens'].mockReturnValueOnce(
        throwError(() => new HttpErrorResponse({ status: 500, error: { error: 'internal detail' } })),
      );
      card.load();
      await settle();
      expect(card.loadError()).toBe(en.mcp.error.serverError);
      expect(fixture.nativeElement.textContent).not.toContain('internal detail');
      api['listTokens'].mockReturnValue(of(list([token(), token({ id: 't2', prefix: 'vzm_Zz99Yy' })])));
      card.load();
      await settle();
      expect(card.list()?.tokens.length).toBe(2);
      expect(card.loadError()).toBe('');
    });
  });

  describe('QA-A6-F07: the name is counted by code point, not cut by the browser', () => {
    it('64 astral characters can be typed in whole and make a valid name', async () => {
      const card = await create();
      card.openCreate();
      await settle();
      const input = document.body.querySelector<HTMLInputElement>('.ant-modal input[name="name"]')!;
      expect(input.hasAttribute('maxlength')).toBe(false);
      input.value = '😀'.repeat(64);
      input.dispatchEvent(new Event('input'));
      await settle();
      expect(Array.from(card.newName()).length).toBe(64);
      expect(q('mcp-name-error')).toBeNull();
      card.toggleServer('s1', true);
      expect(card.canCreate()).toBe(true);
    });

    it('65 astral characters are refused with the validator text, and a lone surrogate too (F08)', async () => {
      const card = await create();
      card.openCreate();
      await settle();
      const input = document.body.querySelector<HTMLInputElement>('.ant-modal input[name="name"]')!;
      for (const bad of ['😀'.repeat(65), 'ab\ud800']) {
        input.value = bad;
        input.dispatchEvent(new Event('input'));
        await settle();
        expect(q('mcp-name-error')?.textContent, JSON.stringify(bad)).toContain(en.mcp.validation.nameInvalid);
        card.toggleServer('s1', true);
        expect(card.canCreate()).toBe(false);
      }
    });
  });

  describe('QA-A6-F06: MCP switched off while the create dialog is open', () => {
    it('the dialog shows the localized sentence and its submit button is disabled', async () => {
      const card = await create('uk');
      card.openCreate();
      await settle();
      card.newName.set('ci');
      card.toggleServer('s1', true);
      // the answer: 404 0x0010000F
      api['createToken'].mockReturnValue(
        throwError(() => new HttpErrorResponse({ status: 404, error: { code: '0x0010000F', error: 'mcp is not enabled' } })),
      );
      card.submitCreate();
      await settle();
      expect(q('mcp-create-error')!.textContent).toContain(uk.mcp.error.mcpOff);
      expect((q('mcp-create-submit') as HTMLButtonElement).disabled).toBe(true);
      expect(card.canCreate()).toBe(false);
    });
  });

  describe('QA-A6-F11: the dialogs have an accessible name', () => {
    it('the create dialog is a named modal dialog', async () => {
      const card = await create();
      card.openCreate();
      await settle();
      const dialog = q('mcp-create-form')!.closest('[role="dialog"]') as HTMLElement;
      expect(dialog).not.toBeNull();
      expect(dialog.getAttribute('aria-label')).toBe(en.mcp.create.title);
      expect(dialog.getAttribute('aria-modal')).toBe('true');
    });

    it('the one-time dialog is a named modal dialog, in Ukrainian in uk', async () => {
      const card = await create('uk');
      await mint(card);
      const dialog = q('mcp-secret')!.closest('[role="dialog"]') as HTMLElement;
      expect(dialog.getAttribute('aria-label')).toBe(uk.mcp.secret.title);
      expect(dialog.getAttribute('aria-modal')).toBe('true');
    });

    it('the secret box is still a read-only plain text field with autocomplete off', async () => {
      const card = await create();
      await mint(card);
      const box = q('mcp-secret') as HTMLInputElement;
      expect(box.readOnly).toBe(true);
      expect(box.type).toBe('text');
      expect(box.getAttribute('autocomplete')).toBe('off');
      expect(box.value).toBe(SECRET);
    });
  });

  describe('QA-A6-F13: the clipboard paths', () => {
    it('success: Copy writes exactly the token, says so, and the button reads Copied', async () => {
      const card = await create();
      await mint(card);
      (q('mcp-copy') as HTMLButtonElement).click();
      await settle();
      expect(clipboard!.writeText).toHaveBeenCalledTimes(1);
      expect(clipboard!.writeText).toHaveBeenCalledWith(SECRET);
      expect(card.copied()).toBe(true);
      expect(q('mcp-copy-failed')).toBeNull();
      expect(q('mcp-copy')!.textContent).toContain(en.mcp.secret.copiedButton);
    });

    it('failure: a refused write says to copy by hand and leaves the token in the box', async () => {
      const card = await create();
      await mint(card);
      clipboard!.writeText.mockRejectedValue(new DOMException('denied', 'NotAllowedError'));
      (q('mcp-copy') as HTMLButtonElement).click();
      await settle();
      expect(card.copied()).toBe(false);
      expect(q('mcp-copy-failed')!.textContent).toContain(en.mcp.secret.copyFailed);
      expect((q('mcp-secret') as HTMLInputElement).value).toBe(SECRET);
    });

    it('an insecure context (navigator.clipboard undefined) fails the same way, without a throw', async () => {
      const card = await create();
      await mint(card);
      Object.defineProperty(navigator, 'clipboard', { value: undefined, configurable: true });
      (q('mcp-copy') as HTMLButtonElement).click();
      await settle();
      expect(card.copyFailed()).toBe(true);
      expect(q('mcp-copy-failed')).not.toBeNull();
    });

    it('the example copy: success writes the command with the placeholder; failure says to copy by hand', async () => {
      const card = await create();
      await mint(card);
      (q('mcp-copy-example') as HTMLButtonElement).click();
      await settle();
      expect(clipboard!.writeText).toHaveBeenCalledTimes(1);
      const written = clipboard!.writeText.mock.calls[0][0] as string;
      expect(written).toContain('$VEZHA_MCP_TOKEN');
      expect(written).not.toContain(SECRET);
      expect(card.statusText()).toBe(en.mcp.secret.exampleCopied);
      clipboard!.writeText.mockRejectedValue(new Error('denied'));
      (q('mcp-copy-example') as HTMLButtonElement).click();
      await settle();
      expect(card.statusText()).toBe(en.mcp.secret.copyFailed);
    });
  });
});
