import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { ModalOptions, NzModalModule, NzModalService } from 'ng-zorro-antd/modal';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { McpTokensCardComponent } from './mcp-tokens-card.component';
import { McpApiService } from '../../core/api/mcp-api.service';
import { ServerService } from '../../core/api/server.service';
import { McpTokenCreated, McpTokenList, McpTokenSummary } from '../../core/models/mcp.model';
import { Server } from '../../core/models/server.model';
import { MyRole } from '../../core/utils/server-roles';
import en from '../../../../public/assets/i18n/en.json';
import uk from '../../../../public/assets/i18n/uk.json';

/**
 * VEZHA-25 A6: the cluster-level token list. HTTP is mocked at `McpApiService`; the translations
 * are the real en.json / uk.json. The secret is a recognisable string so every place it could
 * leak into (the DOM after close, storage, the console, the list) can be searched for it.
 */
describe('McpTokensCardComponent (VEZHA-25 A6)', () => {
  const CID = 'cluster-1';
  const SECRET = 'vzm_Ab12Cd' + 'S3cr3tS3cr3tS3cr3tS3cr3tS3cr3tS3cr3tS3cr3t1';

  let api: Record<string, ReturnType<typeof vi.fn>>;
  let serverApi: Record<string, ReturnType<typeof vi.fn>>;
  let message: { success: ReturnType<typeof vi.fn>; error: ReturnType<typeof vi.fn> };
  let fixture: ComponentFixture<McpTokensCardComponent>;
  let clipboard: { writeText: ReturnType<typeof vi.fn> };
  let consoleSpies: ReturnType<typeof vi.spyOn>[];
  // The Angular unit-test runner shares one jsdom between the spec files of a worker
  // (isolate: false), so a navigator.clipboard left behind here, non-writable as
  // defineProperty makes it, breaks the next spec file that assigns its own.
  let originalClipboard: PropertyDescriptor | undefined;

  const OWNER: MyRole = { role: 'Owner', isPlatformAdmin: false };
  const ADMIN: MyRole = { role: 'Admin', isPlatformAdmin: false };
  const PLATFORM_ADMIN: MyRole = { role: null, isPlatformAdmin: true };
  const PLATFORM_ADMIN_VIEWER: MyRole = { role: 'Viewer', isPlatformAdmin: true };
  const MANAGER: MyRole = { role: 'Manager', isPlatformAdmin: false };
  const VIEWER: MyRole = { role: 'Viewer', isPlatformAdmin: false };

  const servers = [
    { id: 's1', name: 'web-01', alias: null, hostname: 'web-01.example.com' },
    { id: 's2', name: 'db-01', alias: 'Database', hostname: 'db-01.example.com' },
  ] as unknown as Server[];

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

  const list = (tokens: McpTokenSummary[], limit = 20): McpTokenList => ({
    tokens,
    activeCount: tokens.filter((t) => t.status === 'active').length,
    limit,
  });

  const created = (over: Partial<McpTokenCreated> = {}): McpTokenCreated => ({
    id: 't2',
    name: 'new-token',
    token: SECRET,
    prefix: SECRET.slice(0, 10),
    level: 'read',
    serverIds: ['s1'],
    expiresAt: '2030-01-08T00:00:00Z',
    expiresInSeconds: 604800,
    ...over,
  });

  async function create(
    me: MyRole | null,
    opts: { grantHolder?: boolean; lang?: 'en' | 'uk' } = {},
  ): Promise<McpTokensCardComponent> {
    await TestBed.configureTestingModule({
      // NzModalModule is what the app provides at the root (app.config): the card opens its dialogs
      // through NzModalService, like every other screen
      imports: [McpTokensCardComponent, TranslateModule.forRoot(), NzModalModule],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        { provide: McpApiService, useValue: api },
        { provide: ServerService, useValue: serverApi },
        { provide: NzMessageService, useValue: message },
      ],
    }).compileComponents();
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', en);
    translate.setTranslation('uk', uk);
    translate.use(opts.lang ?? 'en');

    fixture = TestBed.createComponent(McpTokensCardComponent);
    fixture.componentRef.setInput('clusterId', CID);
    fixture.componentRef.setInput('me', me);
    fixture.componentRef.setInput('grantHolder', opts.grantHolder ?? false);
    await settle();
    return fixture.componentInstance;
  }

  /** The NzModalService the card itself uses (NzModalModule provides its own instance for it). */
  const modalService = (): NzModalService => TestBed.inject(NzModalService);

  /** The value of the secret input of the open dialog ('' when it is gone). */
  const secretInputValue = (): string =>
    (body().querySelector<HTMLInputElement>('[data-testid="mcp-secret"]')?.value) ?? '';

  /** Everything a person could read or copy from the page: text, and the values of all inputs. */
  const everythingShown = (): string =>
    body().innerHTML +
    body().textContent +
    Array.from(body().querySelectorAll<HTMLInputElement>('input,textarea'))
      .map((i) => i.value)
      .join('\n');

  /** The options of the last `modal.confirm` call (the spy keeps them). */
  const confirmOpts = (spy: { mock: { lastCall?: unknown[] } }): ModalOptions =>
    spy.mock.lastCall![0] as ModalOptions;

  const el = () => fixture.nativeElement as HTMLElement;
  /** The page, the overlay of the dialogs included. */
  const body = () => document.body;
  const q = (testId: string) => body().querySelector<HTMLElement>(`[data-testid="${testId}"]`);
  const all = (testId: string) => Array.from(body().querySelectorAll<HTMLElement>(`[data-testid="${testId}"]`));

  async function settle(): Promise<void> {
    for (let i = 0; i < 3; i++) {
      fixture.detectChanges();
      await fixture.whenStable();
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
    fixture.detectChanges();
  }

  /**
   * jsdom plays no CSS animation, so the dialog's leave animation never ends by itself: end it (what
   * the browser does), which is when the dialog restores focus and reports `afterClose`.
   */
  async function finishDialogAnimations(): Promise<void> {
    for (const dialog of Array.from(body().querySelectorAll('.ant-modal'))) {
      dialog.dispatchEvent(new Event('animationend'));
    }
    await settle();
  }

  /** Sets the value of an input the way a person does (the event the form directives listen to). */
  async function typeInto(input: HTMLInputElement, text: string): Promise<void> {
    input.value = text;
    input.dispatchEvent(new Event('input'));
    await settle();
  }

  async function check(input: HTMLInputElement, on: boolean): Promise<void> {
    input.checked = on;
    input.dispatchEvent(new Event('change'));
    await settle();
  }

  /** Opens the create dialog and fills it: a name and the given servers. */
  async function fillCreate(name: string, serverIds: string[]): Promise<void> {
    (q('mcp-create') as HTMLButtonElement).click();
    await settle();
    await typeInto(body().querySelector<HTMLInputElement>('input[name="name"]')!, name);
    for (const id of serverIds) {
      const box = body().querySelector<HTMLInputElement>(`input[name="srv-${id}"]`)!;
      await check(box, true);
    }
  }

  beforeEach(() => {
    api = {
      listTokens: vi.fn().mockReturnValue(of(list([token()]))),
      createToken: vi.fn(),
      revokeToken: vi.fn().mockReturnValue(of(undefined)),
      revokeAll: vi.fn().mockReturnValue(of({ revoked: 1 })),
    };
    serverApi = { getByCluster: vi.fn().mockReturnValue(of(servers)) };
    message = { success: vi.fn(), error: vi.fn() };
    clipboard = { writeText: vi.fn().mockResolvedValue(undefined) };
    originalClipboard = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
    Object.defineProperty(navigator, 'clipboard', { value: clipboard, configurable: true });
    consoleSpies = (['log', 'info', 'warn', 'error', 'debug'] as const).map((m) =>
      vi.spyOn(console, m).mockImplementation(() => undefined),
    );
  });

  afterEach(() => {
    consoleSpies.forEach((s) => s.mockRestore());
    if (originalClipboard) Object.defineProperty(navigator, 'clipboard', originalClipboard);
    else Reflect.deleteProperty(navigator, 'clipboard');
    window.localStorage.clear();
    window.sessionStorage.clear();
  });

  describe('who sees the card (the roles the backend passes)', () => {
    for (const [label, me, grantHolder] of [
      ['Owner', OWNER, false],
      ['Admin', ADMIN, false],
      ['platform admin who is not a member', PLATFORM_ADMIN, false],
      ['platform admin who is a Viewer member', PLATFORM_ADMIN_VIEWER, false],
      ['legacy grant holder', null, true],
    ] as const) {
      it(`shows the list and loads it for the ${label}`, async () => {
        await create(me, { grantHolder });
        expect(q('mcp-tokens-card')).not.toBeNull();
        expect(api['listTokens']).toHaveBeenCalledWith(CID);
        expect(all('mcp-token-row')).toHaveLength(1);
      });
    }

    for (const [label, me] of [
      ['Manager', MANAGER],
      ['Viewer', VIEWER],
      ['caller whose role is not known yet', null],
      ['caller with a lower-case role', { role: 'admin', isPlatformAdmin: false }],
    ] as const) {
      it(`shows nothing and asks the backend nothing for the ${label}`, async () => {
        await create(me);
        expect(q('mcp-tokens-card')).toBeNull();
        expect(api['listTokens']).not.toHaveBeenCalled();
        expect(serverApi['getByCluster']).not.toHaveBeenCalled();
      });
    }

    it('the create button is for an EXPLICIT Admin or Owner member only', async () => {
      for (const me of [OWNER, ADMIN]) {
        TestBed.resetTestingModule();
        await create(me);
        expect(q('mcp-create')).not.toBeNull();
        expect(q('mcp-no-grant')).toBeNull();
      }
      for (const [me, grantHolder] of [
        [PLATFORM_ADMIN, false],
        [PLATFORM_ADMIN_VIEWER, false],
        [null, true],
      ] as const) {
        TestBed.resetTestingModule();
        await create(me, { grantHolder });
        expect(q('mcp-create')).toBeNull();
        expect(q('mcp-no-grant')).not.toBeNull();
        // ...but they list, and may revoke and revoke all
        expect(q('mcp-revoke')).not.toBeNull();
        expect(q('mcp-revoke-all')).not.toBeNull();
      }
    });

    it('a caller who may not grant never mints, even through the component API', async () => {
      const c = await create(PLATFORM_ADMIN);
      c.openCreate();
      expect(c.createOpen()).toBe(false);
      c.newName.set('x');
      c.newServerIds.set(['s1']);
      expect(c.canCreate()).toBe(false);
      c.submitCreate();
      expect(api['createToken']).not.toHaveBeenCalled();
    });
  });

  describe('the list', () => {
    it('shows prefix, name, level, server names, expiry, last use and status; never more than the prefix', async () => {
      const t = token({
        servers: [
          { serverId: 's1', level: 'read' },
          { serverId: 's2', level: 'read' },
          { serverId: 'gone-server-id', level: 'read' },
        ],
        lastUsedAt: '2030-01-02T00:00:00Z',
        lastUsedIp: '10.1.2.3',
      });
      // a hostile or future answer: a field that must never be rendered
      (t as unknown as Record<string, unknown>)['token'] = SECRET;
      api['listTokens'].mockReturnValue(of(list([t])));
      await create(OWNER);
      const row = q('mcp-token-row')!;
      expect(row.textContent).toContain('vzm_Ab12Cd');
      expect(row.textContent).toContain('ci-bot');
      expect(row.textContent).toContain('web-01');
      expect(row.textContent).toContain('Database'); // the alias wins
      expect(row.textContent).toContain('gone-ser'); // an unknown server: the short id
      expect(row.textContent).toContain('10.1.2.3');
      expect(row.textContent).toContain(en.mcp.tokens.status.active);
      expect(body().innerHTML).not.toContain(SECRET);
    });

    it('shows "never" for a token that was not used', async () => {
      await create(OWNER);
      expect(q('mcp-token-row')!.textContent).toContain(en.mcp.tokens.neverUsed);
    });

    it('hides revoked and expired tokens by default, shows them on request, and offers revoke only for live ones', async () => {
      api['listTokens'].mockReturnValue(
        of(
          list([
            token({ id: 'a', name: 'live' }),
            token({ id: 'b', name: 'old', status: 'expired' }),
            token({ id: 'c', name: 'dead', status: 'revoked', revokedAt: '2030-01-03T00:00:00Z' }),
          ]),
        ),
      );
      await create(OWNER);
      expect(all('mcp-token-row')).toHaveLength(1);
      await check(q('mcp-show-inactive') as HTMLInputElement, true);
      expect(all('mcp-token-row')).toHaveLength(3);
      const revokeButtons = all('mcp-revoke');
      expect(revokeButtons).toHaveLength(2); // live and expired, not the revoked one
    });

    it('shows the count against the limit and the empty state', async () => {
      api['listTokens'].mockReturnValue(of(list([])));
      await create(OWNER);
      expect(q('mcp-count')!.textContent).toContain('0 of 20');
      expect(q('mcp-empty')).not.toBeNull();
      expect(q('mcp-revoke-all')).toBeNull(); // nothing to revoke
    });

    it('says a removed, demoted or promoted member loses the tokens he created', async () => {
      await create(OWNER);
      expect(q('mcp-member-note')!.textContent).toContain(en.mcp.tokens.memberNote);
    });

    it('removes itself when MCP is not enabled on the deployment (404 0x0010000F)', async () => {
      api['listTokens'].mockReturnValue(
        throwError(() => new HttpErrorResponse({ status: 404, error: { error: 'x', code: '0x0010000F' } })),
      );
      await create(OWNER);
      expect(q('mcp-tokens-card')).toBeNull();
    });

    it('shows a mapped message and a retry when the load fails', async () => {
      api['listTokens'].mockReturnValueOnce(
        throwError(() => new HttpErrorResponse({ status: 403, error: { error: 'x', code: '0x00100017' } })),
      );
      const c = await create(OWNER);
      expect(el().textContent).toContain(en.mcp.error.roleBelowAdmin);
      api['listTokens'].mockReturnValue(of(list([token()])));
      c.load();
      await settle();
      expect(all('mcp-token-row')).toHaveLength(1);
    });

    it('still lists when the server names cannot be loaded (short ids)', async () => {
      serverApi['getByCluster'].mockReturnValue(throwError(() => new HttpErrorResponse({ status: 500 })));
      await create(OWNER);
      expect(q('mcp-token-row')!.textContent).toContain('s1');
    });
  });

  describe('creating a token', () => {
    it('sends name, servers, level read and the lifetime of the contract; the secret goes to the one-time dialog', async () => {
      api['createToken'].mockReturnValue(of(created()));
      const c = await create(OWNER);
      await fillCreate('  new-token  ', ['s1', 's2']);
      (q('mcp-create-submit') as HTMLButtonElement).click();
      await settle();
      expect(api['createToken']).toHaveBeenCalledWith(CID, {
        name: 'new-token',
        serverIds: ['s1', 's2'],
        level: 'read',
        expiresInSeconds: 604800,
      });
      expect(c.secret()).toBe(SECRET);
      expect((q('mcp-secret') as HTMLInputElement).value).toBe(SECRET);
      expect(c.createOpen()).toBe(false); // the create dialog is closed
      expect(api['listTokens']).toHaveBeenCalledTimes(2); // the list is reloaded
    });

    it('refuses an empty, over-long or invisible-character name and no server, in the browser', async () => {
      const c = await create(OWNER);
      (q('mcp-create') as HTMLButtonElement).click();
      await settle();
      const submit = () => q('mcp-create-submit') as HTMLButtonElement;
      expect(submit().disabled).toBe(true);

      const nameInput = body().querySelector<HTMLInputElement>('input[name="name"]')!;
      await check(body().querySelector<HTMLInputElement>('input[name="srv-s1"]')!, true);
      expect(submit().disabled).toBe(true); // still no name

      await typeInto(nameInput, 'x'.repeat(65));
      expect(q('mcp-name-error')).not.toBeNull();
      expect(submit().disabled).toBe(true);

      await typeInto(nameInput, `a${String.fromCodePoint(0x202e)}b`);
      expect(q('mcp-name-error')).not.toBeNull();
      expect(submit().disabled).toBe(true);

      await typeInto(nameInput, 'fine');
      expect(q('mcp-name-error')).toBeNull();
      expect(submit().disabled).toBe(false);

      await check(body().querySelector<HTMLInputElement>('input[name="srv-s1"]')!, false);
      expect(submit().disabled).toBe(true); // no server again
      expect(c.canCreate()).toBe(false);
      expect(api['createToken']).not.toHaveBeenCalled();
    });

    it('at 20 active tokens the create button is off and says why', async () => {
      const many = Array.from({ length: 20 }, (_, i) => token({ id: `t${i}`, name: `n${i}` }));
      api['listTokens'].mockReturnValue(of(list(many)));
      await create(OWNER);
      expect((q('mcp-create') as HTMLButtonElement).disabled).toBe(true);
      expect(q('mcp-cap')).not.toBeNull();
      expect(q('mcp-count')!.textContent).toContain('20 of 20');
    });

    it('the 409 of the cap (0x0010001B) is told in our words and the count is reloaded', async () => {
      api['createToken'].mockReturnValue(
        throwError(() => new HttpErrorResponse({ status: 409, error: { error: 'x', code: '0x0010001B' } })),
      );
      const c = await create(OWNER);
      await fillCreate('n', ['s1']);
      (q('mcp-create-submit') as HTMLButtonElement).click();
      await settle();
      expect(q('mcp-create-error')!.textContent).toContain(en.mcp.error.tokenCap);
      expect(api['listTokens']).toHaveBeenCalledTimes(2);
      expect(c.secret()).toBe('');
    });

    it('the 429 of a rate limit is told in our words', async () => {
      api['createToken'].mockReturnValue(
        throwError(() => new HttpErrorResponse({ status: 429, error: { error: 'slow down' } })),
      );
      await create(OWNER);
      await fillCreate('n', ['s1']);
      (q('mcp-create-submit') as HTMLButtonElement).click();
      await settle();
      expect(q('mcp-create-error')!.textContent).toContain(en.mcp.error.rateLimited);
    });

    it('maps the 403 of an Admin who is not an explicit member (0x00100018) and the audit 503 (0x00100015)', async () => {
      const c = await create(OWNER);
      for (const [status, code, key] of [
        [403, '0x00100018', 'notExplicitMember'],
        [503, '0x00100015', 'auditNotWritten'],
        [400, '0x0010001D', 'invalidName'],
        [404, '0x00100007', 'noSuchServer'],
      ] as const) {
        api['createToken'].mockReturnValue(
          throwError(() => new HttpErrorResponse({ status, error: { error: '<b>x</b>', code } })),
        );
        c.openCreate();
        c.newName.set('n');
        c.newServerIds.set(['s1']);
        c.submitCreate();
        expect(c.createError()).toBe(en.mcp.error[key]);
      }
    });

    it('a minted token that fails leaves no secret anywhere', async () => {
      api['createToken'].mockReturnValue(
        throwError(() => new HttpErrorResponse({ status: 503, error: { error: 'x', code: '0x00100014' } })),
      );
      const c = await create(OWNER);
      await fillCreate('n', ['s1']);
      (q('mcp-create-submit') as HTMLButtonElement).click();
      await settle();
      expect(c.secret()).toBe('');
      expect(q('mcp-secret')).toBeNull();
    });
  });

  describe('the one-time secret dialog', () => {
    async function mint(): Promise<McpTokensCardComponent> {
      api['createToken'].mockReturnValue(of(created()));
      const c = await create(OWNER);
      await fillCreate('new-token', ['s1']);
      (q('mcp-create-submit') as HTMLButtonElement).click();
      await settle();
      return c;
    }

    it('shows the token, the warning, the expiry and the client example with a PLACEHOLDER', async () => {
      await mint();
      expect((q('mcp-secret') as HTMLInputElement).value).toBe(SECRET);
      expect((q('mcp-secret') as HTMLInputElement).readOnly).toBe(true);
      expect(q('mcp-secret-warning')!.textContent).toContain('Shown once');
      expect(q('mcp-secret-warning')!.textContent).toContain('can read the granted files');
      const example = q('mcp-example')!.textContent!;
      expect(example).toContain('claude mcp add --transport http vezha');
      expect(example).toContain('/mcp');
      expect(example).toContain('Authorization: Bearer $VEZHA_MCP_TOKEN');
      expect(example).not.toContain(SECRET);
      expect(example).not.toContain('vzm_');
      expect(q('mcp-secret-warning')!.getAttribute('role')).toBe('alert');
    });

    it('the copy button writes the token (and only the token) to the clipboard and says so', async () => {
      const c = await mint();
      (q('mcp-copy') as HTMLButtonElement).click();
      await settle();
      expect(clipboard.writeText).toHaveBeenCalledTimes(1);
      expect(clipboard.writeText).toHaveBeenCalledWith(SECRET);
      expect(c.copied()).toBe(true);
      expect(q('mcp-copy')!.textContent).toContain(en.mcp.secret.copiedButton);
      expect(c.statusText()).toBe(en.mcp.secret.copied);
    });

    it('the example copy button copies the command, never the token', async () => {
      await mint();
      (q('mcp-copy-example') as HTMLButtonElement).click();
      await settle();
      expect(clipboard.writeText).toHaveBeenCalledTimes(1);
      const copied = clipboard.writeText.mock.calls[0][0] as string;
      expect(copied).toContain('$VEZHA_MCP_TOKEN');
      expect(copied).not.toContain(SECRET);
    });

    it('tells the person when the clipboard is refused (select it by hand)', async () => {
      clipboard.writeText.mockRejectedValue(new Error('denied'));
      const c = await mint();
      (q('mcp-copy') as HTMLButtonElement).click();
      await settle();
      expect(c.copyFailed()).toBe(true);
      expect(q('mcp-copy-failed')).not.toBeNull();
      expect((q('mcp-secret') as HTMLInputElement).value).toBe(SECRET); // still there to select
    });

    it('cannot be dismissed by Escape or a click outside: the secret would be lost', async () => {
      const c = await mint();
      // ng-zorro reads the legacy keyCode of the key event
      const escape = () =>
        new KeyboardEvent('keydown', { key: 'Escape', code: 'Escape', keyCode: 27, bubbles: true });
      body().dispatchEvent(escape());
      q('mcp-secret')!.dispatchEvent(escape());
      document.dispatchEvent(escape());
      const mask = body().querySelector<HTMLElement>('.ant-modal-wrap');
      mask?.click();
      await settle();
      expect(c.secret()).toBe(SECRET);
      expect(q('mcp-secret')).not.toBeNull();
    });

    it('closing clears the secret from the component and the page: it is never rendered again', async () => {
      const c = await mint();
      expect(secretInputValue()).toBe(SECRET); // shown while open
      (q('mcp-secret-close') as HTMLButtonElement).click();
      await settle();
      expect(c.secret()).toBe('');
      expect(c.secretVisible()).toBe(false);
      expect(secretInputValue()).toBe('');
      expect(everythingShown()).not.toContain(SECRET);
      // the list reloaded after the mint shows the prefix only
      expect(q('mcp-token-row')!.textContent).not.toContain(SECRET.slice(10, 30));
    });

    it('closing by the X of the dialog clears it too', async () => {
      const c = await mint();
      const dialog = q('mcp-secret')!.closest('.ant-modal') as HTMLElement;
      dialog.querySelector<HTMLElement>('.ant-modal-close')!.click();
      await settle();
      expect(c.secret()).toBe('');
      expect(everythingShown()).not.toContain(SECRET);
    });

    it('the secret is dropped when the component is destroyed with the dialog open', async () => {
      const c = await mint();
      fixture.destroy();
      expect(c.secret()).toBe('');
      expect(everythingShown()).not.toContain(SECRET);
    });

    it('after a second mint the dialog shows the NEW token, not the old one', async () => {
      const c = await mint();
      (q('mcp-secret-close') as HTMLButtonElement).click();
      await settle();
      const second = 'vzm_Zz99Yy' + 'Other'.repeat(8) + 'ab';
      api['createToken'].mockReturnValue(of(created({ token: second, name: 'second' })));
      await fillCreate('second', ['s1']);
      (q('mcp-create-submit') as HTMLButtonElement).click();
      await settle();
      expect((q('mcp-secret') as HTMLInputElement).value).toBe(second);
      expect(everythingShown()).not.toContain(SECRET);
      expect(c.secret()).toBe(second);
    });

    it('never writes the secret to storage, the console, the URL or the toasts', async () => {
      const c = await mint();
      (q('mcp-copy') as HTMLButtonElement).click();
      await settle();
      (q('mcp-secret-close') as HTMLButtonElement).click();
      await settle();
      for (const store of [window.localStorage, window.sessionStorage]) {
        for (let i = 0; i < store.length; i++) {
          const key = store.key(i)!;
          expect(key + store.getItem(key)).not.toContain('vzm_');
        }
      }
      for (const spy of consoleSpies) {
        expect(JSON.stringify(spy.mock.calls)).not.toContain('vzm_');
      }
      expect(window.location.href).not.toContain('vzm_');
      expect(JSON.stringify([message.success.mock.calls, message.error.mock.calls])).not.toContain('vzm_');
      expect(c.statusText()).not.toContain('vzm_');
      expect(document.cookie).not.toContain('vzm_');
    });

    it('returns focus to the create button after the dialog closes', async () => {
      await mint();
      (q('mcp-secret-close') as HTMLButtonElement).click();
      await settle();
      await finishDialogAnimations();
      expect(document.activeElement).toBe(q('mcp-create'));
    });

    it('returns focus to the create button when the create dialog is cancelled', async () => {
      const c = await create(OWNER);
      (q('mcp-create') as HTMLButtonElement).click();
      await settle();
      c.cancelCreate();
      await settle();
      await finishDialogAnimations();
      expect(document.activeElement).toBe(q('mcp-create'));
    });
  });

  describe('revoking', () => {
    it('asks first (a danger confirm), then revokes that one token and reloads', async () => {
      const c = await create(OWNER);
      const confirm = vi.spyOn(modalService(), 'confirm').mockReturnValue(undefined as never);
      (q('mcp-revoke') as HTMLButtonElement).click();
      expect(confirm).toHaveBeenCalledTimes(1);
      expect(api['revokeToken']).not.toHaveBeenCalled(); // nothing before the confirm
      const opts = confirmOpts(confirm);
      expect(opts.nzOkDanger).toBe(true);
      expect(String(opts.nzContent)).toContain('ci-bot');
      (opts.nzOnOk as () => void)();
      expect(api['revokeToken']).toHaveBeenCalledWith(CID, 't1');
      expect(message.success).toHaveBeenCalledWith(en.mcp.tokens.revoked);
      expect(api['listTokens']).toHaveBeenCalledTimes(2);
      expect(c.statusText()).toBe(en.mcp.tokens.revoked);
    });

    it('puts the token name into the confirm text ESCAPED (the dialog binds a string as HTML)', async () => {
      api['listTokens'].mockReturnValue(of(list([token({ name: '<img src=x onerror=alert(1)>' })])));
      await create(OWNER);
      const confirm = vi.spyOn(modalService(), 'confirm').mockReturnValue(undefined as never);
      (q('mcp-revoke') as HTMLButtonElement).click();
      const content = String(confirmOpts(confirm).nzContent);
      expect(content).not.toContain('<img');
      expect(content).toContain('&lt;img');
    });

    it('the platform admin and a grant holder may revoke one token', async () => {
      await create(PLATFORM_ADMIN);
      const confirm = vi.spyOn(modalService(), 'confirm').mockReturnValue(undefined as never);
      (q('mcp-revoke') as HTMLButtonElement).click();
      (confirmOpts(confirm).nzOnOk as () => void)();
      expect(api['revokeToken']).toHaveBeenCalledWith(CID, 't1');
    });

    it('shows a mapped toast when the revoke fails (404 0x0010001A, 503 0x00100015)', async () => {
      const c = await create(OWNER);
      const confirm = vi.spyOn(modalService(), 'confirm').mockReturnValue(undefined as never);
      for (const [status, code, key] of [
        [404, '0x0010001A', 'noSuchToken'],
        [503, '0x00100015', 'auditNotWritten'],
      ] as const) {
        api['revokeToken'].mockReturnValue(throwError(() => new HttpErrorResponse({ status, error: { error: 'x', code } })));
        c.confirmRevoke(token());
        (confirmOpts(confirm).nzOnOk as () => void)();
        expect(message.error).toHaveBeenLastCalledWith(en.mcp.error[key]);
      }
    });

    it('does not offer to revoke an already revoked token, even through the component API', async () => {
      const c = await create(OWNER);
      const confirm = vi.spyOn(modalService(), 'confirm').mockReturnValue(undefined as never);
      c.confirmRevoke(token({ status: 'revoked' }));
      expect(confirm).not.toHaveBeenCalled();
    });

    it('revoke all asks first, says how many, then revokes and reports the count', async () => {
      api['listTokens'].mockReturnValue(of(list([token({ id: 'a' }), token({ id: 'b' })])));
      api['revokeAll'].mockReturnValue(of({ revoked: 2 }));
      await create(OWNER);
      const confirm = vi.spyOn(modalService(), 'confirm').mockReturnValue(undefined as never);
      (q('mcp-revoke-all') as HTMLButtonElement).click();
      expect(api['revokeAll']).not.toHaveBeenCalled();
      const opts = confirmOpts(confirm);
      expect(opts.nzOkDanger).toBe(true);
      expect(String(opts.nzContent)).toContain('2');
      (opts.nzOnOk as () => void)();
      expect(api['revokeAll']).toHaveBeenCalledWith(CID);
      expect(message.success).toHaveBeenCalledWith('2 tokens revoked.');
      expect(api['listTokens']).toHaveBeenCalledTimes(2);
    });

    it('revoke all is there for the platform admin and a grant holder (the kill switch), not for a Viewer', async () => {
      await create(null, { grantHolder: true });
      expect(q('mcp-revoke-all')).not.toBeNull();
      TestBed.resetTestingModule();
      await create(VIEWER);
      expect(q('mcp-revoke-all')).toBeNull();
    });
  });

  describe('accessibility and texts', () => {
    it('labels the revoke buttons with the token name, the dialog fields with labels, and has a live region', async () => {
      await create(OWNER);
      expect(q('mcp-revoke')!.getAttribute('aria-label')).toBe('Revoke token ci-bot');
      (q('mcp-create') as HTMLButtonElement).click();
      await settle();
      const nameInput = body().querySelector<HTMLInputElement>('input[name="name"]')!;
      expect(body().querySelector(`label[for="${nameInput.id}"]`)).not.toBeNull();
      expect(body().querySelector('[aria-live="polite"][role="status"]')).not.toBeNull();
      expect(body().querySelector('[role="dialog"]')).not.toBeNull();
    });

    it('marks the invalid name box', async () => {
      await create(OWNER);
      (q('mcp-create') as HTMLButtonElement).click();
      await settle();
      await typeInto(body().querySelector<HTMLInputElement>('input[name="name"]')!, 'x'.repeat(70));
      expect(body().querySelector('input[name="name"]')!.getAttribute('aria-invalid')).toBe('true');
    });

    it('renders in Ukrainian, with every key present', async () => {
      await create(OWNER, { lang: 'uk' });
      const text = el().textContent!;
      expect(text).toContain(uk.mcp.tokens.title);
      expect(text).toContain(uk.mcp.tokens.memberNote);
      expect(text).not.toContain('mcp.');
    });
  });
});
