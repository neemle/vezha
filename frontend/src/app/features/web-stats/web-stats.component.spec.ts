import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { HttpErrorResponse, provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { NEVER, Observable, of, throwError } from 'rxjs';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { NzMessageService } from 'ng-zorro-antd/message';
import { WebStatsComponent } from './web-stats.component';
import { ClusterService } from '../../core/api/cluster.service';
import { ServerService } from '../../core/api/server.service';
import { Server } from '../../core/models/server.model';

// VEZHA-211: (1) the 7-day error report starts a log scan on the host: Owner, Admin or Manager
// (verify_server_forensics_write_access, 0x000B000B), so the button is offered to no one below
// that, and to no one while the role is unknown; (2) the API answers `{ error, code }`: the toast
// of a failed report shows that text (it read `error.message`, which the backend never sends).

type MyRole = { role: string | null; isPlatformAdmin: boolean };

const MANAGER_TEXT =
  'Manager, Admin or Owner role required to change integrity watches or run forensic scans on a server';

// Every case mounts the whole page: ~0.1 s warm, but the FIRST mount in a worker pays the
// lazy-load and JIT cost, 3-10x a warm one, and under CPU load (cargo beside containers, load
// average 20+) that crossed the 5 s default. So (1) the first mount is done once in beforeAll,
// outside the budget of any assertion, and (2) the cases get a ceiling that a loaded host cannot
// reach. Neither changes what is asserted. A hung case still fails, at 20 s.
const CASE_TIMEOUT_MS = 20_000;
const WARM_UP_TIMEOUT_MS = 60_000;
const WAIT = { timeout: 15_000, interval: 10 };

describe('WebStatsComponent: the error report (VEZHA-211)', { timeout: CASE_TIMEOUT_MS }, () => {
  let fixture: ComponentFixture<WebStatsComponent>;
  let serverService: Record<string, ReturnType<typeof vi.fn>>;
  let message: Record<string, ReturnType<typeof vi.fn>>;

  const server = {
    id: 's1',
    clusterId: 'c1',
    name: 'web-01',
    hostname: 'web-01.example.test',
    alias: null,
    effectiveLicenseLevel: 'Total',
  } as Server;

  async function open(role: Observable<MyRole>, level = 'Total'): Promise<HTMLElement> {
    serverService['getById'].mockReturnValue(of({ ...server, effectiveLicenseLevel: level }));
    await TestBed.configureTestingModule({
      imports: [WebStatsComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: ServerService, useValue: serverService },
        { provide: ClusterService, useValue: { getMyRole: vi.fn().mockReturnValue(role) } },
        { provide: NzMessageService, useValue: message },
      ],
    }).compileComponents();
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', {
      webStats: { errorReportFailed: 'Report failed' },
    });
    translate.use('en');
    fixture = TestBed.createComponent(WebStatsComponent);
    fixture.componentRef.setInput('clusterId', 'c1');
    fixture.componentRef.setInput('serverId', 's1');
    fixture.detectChanges();
    await vi.waitFor(() => expect(fixture.componentInstance.loading()).toBe(false), WAIT);
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  }

  const button = (page: HTMLElement) => page.querySelector('[data-testid="web-stats-report"]');
  const roleTag = (page: HTMLElement) => page.querySelector('[data-testid="web-stats-report-role"]');

  beforeAll(async () => {
    resetMocks();
    await open(of({ role: 'Owner', isPlatformAdmin: false }));
    fixture.destroy();
    TestBed.resetTestingModule();
  }, WARM_UP_TIMEOUT_MS);

  beforeEach(resetMocks);

  function resetMocks(): void {
    serverService = {
      getById: vi.fn(),
      startForensicReport: vi.fn(),
      deleteForensicReport: vi.fn().mockReturnValue(of({})),
    };
    message = { error: vi.fn(), success: vi.fn(), info: vi.fn(), warning: vi.fn() };
  }

  const CASES: { name: string; role: MyRole; offered: boolean }[] = [
    { name: 'an Owner', role: { role: 'Owner', isPlatformAdmin: false }, offered: true },
    { name: 'an Admin', role: { role: 'Admin', isPlatformAdmin: false }, offered: true },
    { name: 'a Manager', role: { role: 'Manager', isPlatformAdmin: false }, offered: true },
    { name: 'a platform admin who is no member', role: { role: null, isPlatformAdmin: true }, offered: true },
    { name: 'a Viewer', role: { role: 'Viewer', isPlatformAdmin: false }, offered: false },
    { name: 'a role the backend does not know', role: { role: 'Superuser', isPlatformAdmin: false }, offered: false },
    { name: 'no role at all', role: { role: null, isPlatformAdmin: false }, offered: false },
  ];

  for (const c of CASES) {
    it(`${c.offered ? 'offers' : 'does not offer'} the report to ${c.name}`, async () => {
      const page = await open(of(c.role));
      expect(button(page) !== null).toBe(c.offered);
      // below the gate the page says why instead of showing a button that ends in a 403
      expect(roleTag(page) !== null).toBe(!c.offered);
    });
  }

  it('offers nothing while the role loads, nor when it cannot be read', async () => {
    const pending = await open(NEVER);
    expect(button(pending)).toBeNull();
    expect(roleTag(pending)).not.toBeNull();
    fixture.destroy();
    TestBed.resetTestingModule();
    const broken = await open(throwError(() => new HttpErrorResponse({ status: 500 })));
    expect(button(broken)).toBeNull();
  });

  it('keeps the Total-plan tag, not the role tag, on a server without the Total licence', async () => {
    const page = await open(of({ role: 'Owner', isPlatformAdmin: false }), 'Pro');
    expect(button(page)).toBeNull();
    expect(roleTag(page)).toBeNull();
  });

  it('shows the text of the API error, from { error, code }, when the report is refused', async () => {
    serverService['startForensicReport'].mockReturnValue(
      throwError(
        () =>
          new HttpErrorResponse({
            status: 403,
            statusText: 'Forbidden',
            error: { error: MANAGER_TEXT, code: '0x000B000B' },
          }),
      ),
    );
    await open(of({ role: 'Manager', isPlatformAdmin: false }));
    await fixture.componentInstance.generateErrorReport();

    expect(message['error']).toHaveBeenCalledTimes(1);
    expect(message['error'].mock.calls[0][0]).toBe(`Report failed: ${MANAGER_TEXT}`);
    expect(message['error'].mock.calls[0][0]).not.toContain('[object Object]');
    // the report never started, so nothing is deleted
    expect(serverService['deleteForensicReport']).not.toHaveBeenCalled();
    expect(fixture.componentInstance.reportBusy()).toBe(false);
  });

  it('falls back to the generic text for an error without a text, and ignores a `message` field', async () => {
    for (const error of [null, { message: 'not what the API sends' }, 'Forbidden']) {
      message['error'].mockClear();
      serverService['startForensicReport'].mockReturnValue(
        throwError(() => new HttpErrorResponse({ status: 500, error })),
      );
      TestBed.resetTestingModule();
      await open(of({ role: 'Manager', isPlatformAdmin: false }));
      await fixture.componentInstance.generateErrorReport();
      expect(message['error'].mock.calls[0][0]).toBe('Report failed');
    }
  });
});
