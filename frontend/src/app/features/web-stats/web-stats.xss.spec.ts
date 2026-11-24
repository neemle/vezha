import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { HttpErrorResponse, provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { of, throwError } from 'rxjs';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { NzMessageService } from 'ng-zorro-antd/message';
import { WebStatsComponent } from './web-stats.component';
import { ClusterService } from '../../core/api/cluster.service';
import { ServerService } from '../../core/api/server.service';
import { Server } from '../../core/models/server.model';

/**
 * VEZHA-198 / VEZHA-151 QA: ng-zorro renders a STRING handed to `message.error` as HTML (it is
 * bound with `[innerHTML]`). The toast of a failed error report carries text the AGENT reported
 * (the scan error of the status poll, a refusal the backend relays), so it must reach the message
 * service as escaped text; the fixed fallback text is unchanged.
 */
const HOSTILE = '<img src=x onerror=alert(1)><a href="https://evil.example">click</a> & "q"';
const ESCAPED =
  '&lt;img src=x onerror=alert(1)&gt;&lt;a href=&quot;https://evil.example&quot;&gt;click&lt;/a&gt; &amp; &quot;q&quot;';

const CASE_TIMEOUT_MS = 20_000;
const WARM_UP_TIMEOUT_MS = 60_000;
const WAIT = { timeout: 15_000, interval: 10 };

describe('WebStatsComponent: agent text in the error report toast is escaped (XSS)', { timeout: CASE_TIMEOUT_MS }, () => {
  let fixture: ComponentFixture<WebStatsComponent>;
  let serverService: Record<string, ReturnType<typeof vi.fn>>;
  let message: Record<string, ReturnType<typeof vi.fn>>;

  const server = {
    id: 's1', clusterId: 'c1', name: 'web-01', hostname: 'web-01.example.test', alias: null,
    effectiveLicenseLevel: 'Total',
  } as Server;

  function resetMocks(): void {
    serverService = {
      getById: vi.fn().mockReturnValue(of(server)),
      startForensicReport: vi.fn(),
      getForensicReportStatus: vi.fn(),
      deleteForensicReport: vi.fn().mockReturnValue(of({})),
    };
    message = { error: vi.fn(), success: vi.fn(), info: vi.fn(), warning: vi.fn() };
  }

  async function open(): Promise<void> {
    await TestBed.configureTestingModule({
      imports: [WebStatsComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: ServerService, useValue: serverService },
        {
          provide: ClusterService,
          useValue: { getMyRole: vi.fn().mockReturnValue(of({ role: 'Manager', isPlatformAdmin: false })) },
        },
        { provide: NzMessageService, useValue: message },
      ],
    }).compileComponents();
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', { webStats: { errorReportFailed: 'Report failed' } });
    translate.use('en');
    fixture = TestBed.createComponent(WebStatsComponent);
    fixture.componentRef.setInput('clusterId', 'c1');
    fixture.componentRef.setInput('serverId', 's1');
    fixture.detectChanges();
    await vi.waitFor(() => expect(fixture.componentInstance.loading()).toBe(false), WAIT);
    fixture.detectChanges();
  }

  /** What ng-zorro does with a string message: it becomes the innerHTML of the toast. */
  function expectShownAsText(text: unknown): void {
    expect(text).toBe(`Report failed: ${ESCAPED}`);
    const toast = document.createElement('div');
    toast.innerHTML = text as string;
    expect(toast.querySelector('img, a, script')).toBeNull();
    expect(toast.textContent).toBe(`Report failed: ${HOSTILE}`);
  }

  beforeAll(async () => {
    resetMocks();
    await open();
    fixture.destroy();
    TestBed.resetTestingModule();
  }, WARM_UP_TIMEOUT_MS);

  beforeEach(resetMocks);

  afterEach(() => {
    TestBed.resetTestingModule();
  });

  it('escapes the scan error the agent reported in the status poll', async () => {
    serverService['startForensicReport'].mockReturnValue(of({ reportId: 'r1' }));
    serverService['getForensicReportStatus'].mockReturnValue(of({ status: 'error', error: HOSTILE }));
    await open();
    await fixture.componentInstance.generateErrorReport();
    expect(message['error']).toHaveBeenCalledTimes(1);
    expectShownAsText(message['error'].mock.calls[0][0]);
    expect(message['error'].mock.calls[0][1]).toEqual({ nzDuration: 8000 });
    // the report did start, so the temp file is freed
    expect(serverService['deleteForensicReport']).toHaveBeenCalledWith('c1', 's1', 'r1');
  });

  it('escapes the text of an API refusal ({ error, code }) that quotes the agent', async () => {
    serverService['startForensicReport'].mockReturnValue(
      throwError(() => new HttpErrorResponse({ status: 502, error: { error: HOSTILE, code: '0x00030030' } })),
    );
    await open();
    await fixture.componentInstance.generateErrorReport();
    expect(message['error']).toHaveBeenCalledTimes(1);
    expectShownAsText(message['error'].mock.calls[0][0]);
  });

  it('escapes the message of a plain Error (a JSON parse error quotes the agent payload)', async () => {
    serverService['startForensicReport'].mockReturnValue(throwError(() => new Error(HOSTILE)));
    await open();
    await fixture.componentInstance.generateErrorReport();
    expectShownAsText(message['error'].mock.calls[0][0]);
  });

  it('leaves the fixed fallback text as it is', async () => {
    serverService['startForensicReport'].mockReturnValue(
      throwError(() => new HttpErrorResponse({ status: 500, error: null })),
    );
    await open();
    await fixture.componentInstance.generateErrorReport();
    expect(message['error'].mock.calls[0][0]).toBe('Report failed');
  });
});
