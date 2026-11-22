import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, ComponentRef } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { AuditListComponent } from './audit-list.component';
import { AuditService } from '../../core/api/audit.service';
import { AuditLogPage } from '../../core/models/audit-log.model';
import { PageEvent } from '../../shared/components';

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
});
