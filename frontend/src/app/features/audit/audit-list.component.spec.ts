import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, ComponentRef } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { AuditListComponent } from './audit-list.component';
import { AuditService } from '../../core/api/audit.service';
import { AuditLogPage } from '../../core/models/audit-log.model';
import { PageEvent } from '../../shared/components';
import en from '../../../../public/assets/i18n/en.json';
import uk from '../../../../public/assets/i18n/uk.json';

// The FIRST render of this page in a worker pays the lazy-load and JIT cost, 3-10x a warm one,
// and under CPU load (cargo beside containers, load average 20+) the first rendering case
// ('should wrap a long typed command...') crossed the 5 s default. The first render is done once
// in beforeAll, outside the budget of any assertion; the cases keep a ceiling a loaded host
// cannot reach. Neither changes what is asserted.
const CASE_TIMEOUT_MS = 20_000;
const WARM_UP_TIMEOUT_MS = 60_000;

describe('AuditListComponent', { timeout: CASE_TIMEOUT_MS }, () => {
  let component: AuditListComponent;
  let fixture: ComponentFixture<AuditListComponent>;
  let componentRef: ComponentRef<AuditListComponent>;
  let auditServiceSpy: any;

  const mockPage: AuditLogPage = {
    total: 100,
    page: 1,
    pageSize: 50,
    items: [
      {
        id: 'log-1',
        actorType: 'User',
        actorId: 'user-1',
        action: 'ServerAdmit',
        resourceType: 'Server',
        resourceId: 'server-1',
        metadata: null,
        ip: '10.0.0.1',
        createdAt: '2024-01-01T00:00:00Z',
      },
    ],
  };

  beforeAll(async () => {
    await setUp();
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
    fixture.destroy();
    TestBed.resetTestingModule();
  }, WARM_UP_TIMEOUT_MS);

  beforeEach(setUp);

  async function setUp(): Promise<void> {
    auditServiceSpy = { getByCluster: vi.fn() };
    auditServiceSpy.getByCluster.mockReturnValue(of(mockPage));

    await TestBed.configureTestingModule({
      imports: [AuditListComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: AuditService, useValue: auditServiceSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(AuditListComponent);
    component = fixture.componentInstance;
    componentRef = fixture.componentRef;

    componentRef.setInput('id', 'cluster-1');
  }

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should load audit log on init', () => {
    component.ngOnInit();
    expect(auditServiceSpy.getByCluster).toHaveBeenCalledWith('cluster-1', 1, 50);
    expect(component.items()).toEqual(mockPage.items);
    expect(component.totalItems()).toBe(100);
    expect(component.loading()).toBe(false);
  });

  it('should handle loading error with HttpErrorResponse', () => {
    const httpError = new HttpErrorResponse({ status: 500, statusText: 'Error' });
    auditServiceSpy.getByCluster.mockReturnValue(throwError(() => httpError));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load audit log: Error');
    expect(component.loading()).toBe(false);
  });

  // VEZHA-207: a Viewer or Manager is refused with a 403 and its own text; the page showed only
  // the (over HTTP/2 empty) statusText: "Failed to load audit log: ".
  it('should show the server message of a 403 refusal', () => {
    const httpError = new HttpErrorResponse({
      status: 403,
      statusText: '',
      error: { error: 'Admin or Owner role required to read the audit log', code: '0x00070005' },
    });
    auditServiceSpy.getByCluster.mockReturnValue(throwError(() => httpError));

    component.ngOnInit();

    expect(component.errorMessage()).toBe(
      'Failed to load audit log: Admin or Owner role required to read the audit log',
    );
  });

  it('should render the server message of a 403 refusal on the page', () => {
    auditServiceSpy.getByCluster.mockReturnValue(
      throwError(
        () =>
          new HttpErrorResponse({
            status: 403,
            statusText: 'Forbidden',
            error: { error: 'Admin or Owner role required to read the audit log' },
          }),
      ),
    );

    component.ngOnInit();
    fixture.detectChanges();

    expect(fixture.nativeElement.textContent).toContain(
      'Admin or Owner role required to read the audit log',
    );
  });

  it('should fall back to the status text when the body carries no message', () => {
    const httpError = new HttpErrorResponse({ status: 403, statusText: 'Forbidden', error: null });
    auditServiceSpy.getByCluster.mockReturnValue(throwError(() => httpError));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load audit log: Forbidden');
  });

  // VEZHA-207 QA: the server's text only, never the raw body, and never as markup.
  it('should show the message only, not the raw JSON body, of an {error, code} answer', () => {
    const httpError = new HttpErrorResponse({
      status: 403,
      statusText: 'Forbidden',
      error: { error: 'Admin or Owner role required to read the audit log', code: '0x00070005' },
    });
    auditServiceSpy.getByCluster.mockReturnValue(throwError(() => httpError));

    component.ngOnInit();
    fixture.detectChanges();

    const text: string = fixture.nativeElement.querySelector('.error-message').textContent;
    expect(text.trim()).toBe(
      'Failed to load audit log: Admin or Owner role required to read the audit log',
    );
    expect(text).not.toContain('0x00070005');
    expect(text).not.toContain('{');
  });

  it('should render a server message with markup as text, not as elements', () => {
    const httpError = new HttpErrorResponse({
      status: 403,
      statusText: 'Forbidden',
      error: { error: '<img src=x onerror=alert(1)><b>bold</b>' },
    });
    auditServiceSpy.getByCluster.mockReturnValue(throwError(() => httpError));

    component.ngOnInit();
    fixture.detectChanges();

    const box: HTMLElement = fixture.nativeElement.querySelector('.error-message');
    expect(box.querySelector('img')).toBeNull();
    expect(box.querySelector('b')).toBeNull();
    expect(box.textContent).toContain('<img src=x onerror=alert(1)><b>bold</b>');
  });

  it('should fall back to the status text when the body is an HTML or text page (a proxy error)', () => {
    const httpError = new HttpErrorResponse({
      status: 502,
      statusText: 'Bad Gateway',
      error: '<html><body>502 Bad Gateway</body></html>',
    });
    auditServiceSpy.getByCluster.mockReturnValue(throwError(() => httpError));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load audit log: Bad Gateway');
  });

  it('should handle loading error with generic error', () => {
    auditServiceSpy.getByCluster.mockReturnValue(throwError(() => new Error('fail')));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load audit log.');
  });

  it('should handle page change', () => {
    component.ngOnInit(); // initial load

    const pageEvent: PageEvent = {
      pageIndex: 1,
      pageSize: 25,
    };

    component.onPageChange(pageEvent);

    expect(component.pageIndex()).toBe(1);
    expect(component.pageSize()).toBe(25);
    // Page param is pageIndex + 1
    expect(auditServiceSpy.getByCluster).toHaveBeenCalledWith('cluster-1', 2, 25);
  });

  it('should handle empty audit log', () => {
    auditServiceSpy.getByCluster.mockReturnValue(of({
      total: 0,
      page: 1,
      pageSize: 50,
      items: [],
    }));

    component.ngOnInit();

    expect(component.items()).toEqual([]);
    expect(component.totalItems()).toBe(0);
  });

  // VEZHA-156: the terminal audit stores up to 8 KiB per row, usually without a space to break
  // at; the command must wrap inside its cell instead of widening the whole table.
  it('should wrap a long typed command inside its cell', async () => {
    const command = 'x'.repeat(8192);
    auditServiceSpy.getByCluster.mockReturnValue(of({
      ...mockPage,
      items: [{ ...mockPage.items[0], action: 'TerminalCommand', metadata: { command } }],
    }));

    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const cmd = (fixture.nativeElement as HTMLElement).querySelector('code.cmd') as HTMLElement;
    expect(cmd).not.toBeNull();
    expect(cmd.textContent).toBe(command);
    const style = getComputedStyle(cmd);
    expect(style.whiteSpace).toBe('pre-wrap');
    expect(style.overflowWrap).toBe('anywhere');
  });

  // VEZHA-106: the writes of alert rules, rule groups and process favourites have their own colour
  // and show their detail (the metric of a rule, the name of a group or a favourite).
  it('should colour the actions of the rule, group and favourite writes', () => {
    expect(component.actionColor('CreateAlertRule')).toBe('green');
    expect(component.actionColor('CreateAlertRuleGroup')).toBe('green');
    expect(component.actionColor('CreateProcessFavorite')).toBe('green');
    expect(component.actionColor('UpdateAlertRule')).toBe('blue');
    expect(component.actionColor('UpdateAlertRuleGroup')).toBe('blue');
    expect(component.actionColor('DeleteAlertRule')).toBe('red');
    expect(component.actionColor('DeleteAlertRuleGroup')).toBe('red');
    expect(component.actionColor('DeleteProcessFavorite')).toBe('red');
    expect(component.actionColor('AcknowledgeIncident')).toBe('orange');
    expect(component.actionColor('SomethingElse')).toBe('default');
  });

  it('should show the detail of an alert rule write and keep the old rows readable', async () => {
    auditServiceSpy.getByCluster.mockReturnValue(of({
      ...mockPage,
      items: [
        { ...mockPage.items[0], id: 'a', action: 'UpdateAlertRule', resourceType: 'AlertRule',
          resourceId: '11111111-2222', metadata: { metric: 'cpu.total' } },
        { ...mockPage.items[0], id: 'b', action: 'CreateAlertRuleGroup', resourceType: 'AlertRuleGroup',
          resourceId: '33333333-4444', metadata: { name: 'disk and load' } },
        { ...mockPage.items[0], id: 'c', action: 'CreateAlertRule', resourceType: 'AlertRule',
          resourceId: null, metadata: { rule: 'cpu' } },
      ],
    }));

    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(text).toContain('UpdateAlertRule');
    expect(text).toContain('AlertRule: cpu.total');
    expect(text).toContain('AlertRuleGroup: disk and load');
    // an old row (no metric, no name) still shows its resource type
    expect(text).toContain('CreateAlertRule');
  });

  it('should start with default page size of 50', () => {
    expect(component.pageSize()).toBe(50);
  });

  it('should start with page index 0', () => {
    expect(component.pageIndex()).toBe(0);
  });

  // VEZHA-25 A6: the MCP rows. A row an MCP token wrote carries the minting HUMAN in `actorId`
  // (and the backend already swaps in `MCP token: <name>`, which the page must not depend on): the
  // page shows the token's name, never the human.
  describe('MCP rows (VEZHA-25 A6)', () => {
    const HUMAN = 'alice@example.com';
    const row = (over: Record<string, unknown>) => ({
      ...mockPage.items[0],
      actorType: 'User',
      actorId: HUMAN,
      ...over,
    });

    async function render(items: unknown[], lang: 'en' | 'uk' = 'en'): Promise<HTMLElement> {
      const translate = TestBed.inject(TranslateService);
      translate.setTranslation('en', en);
      translate.setTranslation('uk', uk);
      translate.use(lang);
      auditServiceSpy.getByCluster.mockReturnValue(of({ ...mockPage, items }));
      fixture.detectChanges();
      await fixture.whenStable();
      fixture.detectChanges();
      return fixture.nativeElement as HTMLElement;
    }

    const actors = (el: HTMLElement) =>
      Array.from(el.querySelectorAll('[data-testid="audit-actor"]')).map((c) => c.textContent?.trim());

    it('labels a McpToken row with the token name, not the human whose id it carries', async () => {
      const el = await render([
        row({
          id: 'm1',
          actorType: 'McpToken',
          actorId: HUMAN,
          action: 'McpCall',
          metadata: { tokenName: 'ci-bot', tool: 'read_file', path: '/srv/app/a.txt', status: 'ok' },
        }),
      ]);
      expect(actors(el)).toEqual(['MCP token: ci-bot']);
      expect(el.textContent).not.toContain(HUMAN);
    });

    it('does not depend on the backend having swapped the actor (a human in actorId is never shown)', async () => {
      const el = await render([
        row({ id: 'm1', actorType: 'McpToken', actorId: HUMAN, action: 'McpCall', metadata: { tokenName: 'n1' } }),
        row({ id: 'm2', actorType: 'McpToken', actorId: 'MCP token: n2', action: 'McpCall', metadata: { tokenName: 'n2' } }),
      ]);
      expect(actors(el)).toEqual(['MCP token: n1', 'MCP token: n2']);
    });

    it('labels a McpToken row without a name as an MCP token (still not the human)', async () => {
      const el = await render([
        row({ id: 'm1', actorType: 'McpToken', actorId: HUMAN, action: 'McpCall', metadata: null }),
        row({ id: 'm2', actorType: 'McpToken', actorId: HUMAN, action: 'McpCall', metadata: { tokenName: '' } }),
      ]);
      expect(actors(el)).toEqual(['MCP token', 'MCP token']);
      expect(el.textContent).not.toContain(HUMAN);
    });

    it('renders a token name that holds markup as text', async () => {
      const el = await render([
        row({ id: 'm1', actorType: 'McpToken', action: 'McpCall', metadata: { tokenName: '<img src=x onerror=alert(1)>' } }),
      ]);
      expect(el.querySelector('img')).toBeNull();
      expect(actors(el)[0]).toContain('<img src=x');
    });

    it('still shows the person for the administration rows (actorType User), with the token name in the detail', async () => {
      const el = await render([
        row({ id: 'a1', action: 'McpTokenCreate', metadata: { tokenName: 'ci-bot', prefix: 'vzm_Ab12Cd' } }),
        row({ id: 'a2', action: 'McpTokenRevoke', metadata: { tokenName: 'old-bot' } }),
        row({ id: 'a3', action: 'McpRevokeAll', metadata: { revoked: 3 } }),
        row({ id: 'a4', action: 'McpServerModeSet', metadata: { serverName: 'web-01', from: 'off', to: 'read' } }),
        row({ id: 'a5', action: 'McpRootsSet', metadata: { serverName: 'web-01', count: 2, widened: true } }),
        row({ id: 'a6', action: 'McpRootsSet', metadata: { serverName: 'web-01', count: 1, widened: false } }),
      ]);
      expect(actors(el)).toEqual(Array(6).fill(HUMAN));
      const details = Array.from(el.querySelectorAll('[data-testid="audit-mcp-detail"]')).map((c) => c.textContent?.trim());
      expect(details).toEqual([
        'Token "ci-bot"',
        'Token "old-bot"',
        '3 token(s) revoked',
        'web-01: off to read',
        'web-01: 2 root(s), access widened',
        'web-01: 1 root(s)',
      ]);
    });

    it('labels the MCP actions in words and keeps other actions as they are', async () => {
      const el = await render([
        row({ id: 'a', action: 'McpCall', actorType: 'McpToken', metadata: { tokenName: 't' } }),
        row({ id: 'b', action: 'McpTokenCreate', metadata: {} }),
        row({ id: 'c', action: 'TerminalOpen', metadata: null }),
      ]);
      const tags = Array.from(el.querySelectorAll('nz-tag')).map((t) => t.textContent?.trim());
      expect(tags).toEqual(['MCP call', 'MCP token created', 'TerminalOpen']);
    });

    it('shows a call as tool, path, outcome, reason and size: metadata only', async () => {
      const el = await render([
        row({
          id: 'c1', actorType: 'McpToken', action: 'McpCall',
          metadata: { tokenName: 't', tool: 'read_file', path: '/srv/a.txt', status: 'ok', bytes: 1200, sha256: 'ab12', durationMs: 7 },
        }),
        row({
          id: 'c2', actorType: 'McpToken', action: 'McpCall',
          metadata: { tokenName: 't', tool: 'list_directory', path: '/etc', status: 'denied', reason: 'path_denied' },
        }),
        row({ id: 'c3', actorType: 'McpToken', action: 'McpCall', metadata: { tokenName: 't', tool: 'stat_path', status: 'started' } }),
        row({ id: 'c4', actorType: 'McpToken', action: 'McpCall', metadata: { tokenName: 't', tool: 'auth', status: 'unknown' } }),
      ]);
      const details = Array.from(el.querySelectorAll('[data-testid="audit-mcp-detail"]')).map((c) => c.textContent?.trim());
      expect(details[0]).toBe('read_file /srv/a.txt (ok) 1200 bytes');
      expect(details[1]).toBe('list_directory /etc (denied) path_denied');
      expect(details[2]).toBe('stat_path (started)');
      expect(details[3]).toBe('auth (outcome unknown)');
      expect(el.textContent).not.toContain('ab12'); // the hash is not a column of this page
    });

    it('colours the MCP actions', () => {
      expect(component.actionColor('McpCall')).toBe('purple');
      expect(component.actionColor('McpTokenCreate')).toBe('green');
      expect(component.actionColor('McpTokenRevoke')).toBe('red');
      expect(component.actionColor('McpRevokeAll')).toBe('red');
      expect(component.actionColor('McpServerModeSet')).toBe('orange');
      expect(component.actionColor('McpRootsSet')).toBe('orange');
    });

    it('labels in Ukrainian', async () => {
      const el = await render(
        [row({ id: 'm1', actorType: 'McpToken', action: 'McpCall', metadata: { tokenName: 'ci-bot', tool: 'read_file', status: 'ok' } })],
        'uk',
      );
      expect(actors(el)).toEqual(['Токен MCP: ci-bot']);
      expect(el.textContent).toContain('Виклик MCP');
      expect(el.textContent).toContain('(успішно)');
    });

    it('leaves the rows of other actions exactly as before (actor id, command, user email, resource)', async () => {
      const el = await render([
        row({ id: 'o1', actorType: 'User', actorId: 'bob@example.com', action: 'TerminalCommand', metadata: { command: 'ls -l' } }),
        row({ id: 'o2', action: 'ServerAdmit', resourceType: 'Server', resourceId: 'abcdef12-0000', metadata: null }),
      ]);
      expect(actors(el)).toEqual(['bob@example.com', HUMAN]);
      expect(el.textContent).toContain('ls -l');
      expect(el.textContent).toMatch(/Server\s*: abcdef12/);
    });
  });
});
