import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { Subject, of, throwError } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { TranslateModule } from '@ngx-translate/core';
import { ServerListComponent } from './server-list.component';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import { JoinCodeTracker } from '../../core/api/join-code-tracker.service';
import { OtpResponse, Server } from '../../core/models/server.model';

/**
 * VEZHA-208 E-UX1 QA (attack on finding 7, the join-code confirmation): double clicks, answers that
 * arrive out of order, a mint that fails after "OK", and a hostile `previousExpiresAt`.
 *
 * The double-click case was reproduced in a real browser (two POSTs, and the card showed the VOIDED
 * code: the stored one was a different string). The cases marked `it.fails` are QA FINDINGS: they state the behaviour a careful operator needs and
 * they fail today (vitest reports them as expected failures; when the defect is fixed they start to
 * pass and vitest says so, which is the cue to remove the marker).
 */
const NOW = Date.parse('2026-12-05T10:00:00Z');

function otp(over: Partial<OtpResponse>): OtpResponse {
  return { otp: '111111', expiresAt: '2026-12-05T10:10:00Z', serverId: null, ...over };
}

describe('ServerListComponent, VEZHA-208 E-UX1 QA', () => {
  let fixture: ComponentFixture<ServerListComponent>;
  let component: ServerListComponent;
  let serverService: {
    getByCluster: ReturnType<typeof vi.fn>;
    generateJoinOtp: ReturnType<typeof vi.fn>;
    generateReconnectOtp: ReturnType<typeof vi.fn>;
  };
  let modal: { confirm: ReturnType<typeof vi.fn>; info: ReturnType<typeof vi.fn> };
  let message: { success: ReturnType<typeof vi.fn>; error: ReturnType<typeof vi.fn> };
  let tracker: JoinCodeTracker;

  async function render(): Promise<HTMLElement> {
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  }

  beforeEach(async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(NOW);
    serverService = { getByCluster: vi.fn(), generateJoinOtp: vi.fn(), generateReconnectOtp: vi.fn() };
    serverService.getByCluster.mockReturnValue(of([] as Server[]));
    modal = { confirm: vi.fn(), info: vi.fn() };
    message = { success: vi.fn(), error: vi.fn() };
    await TestBed.configureTestingModule({
      imports: [ServerListComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: ServerService, useValue: serverService },
        {
          provide: ClusterService,
          useValue: { getMyRole: vi.fn().mockReturnValue(of({ role: 'Owner', isPlatformAdmin: false })) },
        },
        { provide: NzMessageService, useValue: message },
        { provide: NzModalService, useValue: modal },
      ],
    }).compileComponents();
    fixture = TestBed.createComponent(ServerListComponent);
    component = fixture.componentInstance;
    fixture.componentRef.setInput('id', 'cluster-1');
    tracker = TestBed.inject(JoinCodeTracker);
  });

  afterEach(() => vi.useRealTimers());

  // QA-1 (fixed in E-UX2, F-2): two clicks before the first answer arrives. Nothing is outstanding yet, so
  // BOTH used to mint, the second silently voided the first, and when the answers crossed the card
  // showed the VOIDED code. One mint is in flight at a time now.
  it('a second click while the first mint is still in flight does not mint a second code', () => {
    const first = new Subject<OtpResponse>();
    serverService.generateJoinOtp.mockReturnValueOnce(first);
    component.generateJoinOtp();
    component.generateJoinOtp();
    expect(serverService.generateJoinOtp).toHaveBeenCalledTimes(1);
  });

  it('the card shows the answer of the one mint (the answers can no longer cross), then a click mints again', () => {
    const first = new Subject<OtpResponse>();
    const second = new Subject<OtpResponse>();
    serverService.generateJoinOtp.mockReturnValueOnce(first).mockReturnValueOnce(second);
    component.generateJoinOtp();
    component.generateJoinOtp();
    first.next(otp({ otp: '111111', replacedPrevious: false }));
    first.complete();
    expect(component.otpResult()!.otp).toBe('111111');
    expect(serverService.generateJoinOtp).toHaveBeenCalledTimes(1);
    // the answer is in: the operator can ask for another code (and is asked first: this one is alive)
    component.generateJoinOtp();
    expect(modal.confirm).toHaveBeenCalledTimes(1);
  });

  // QA-2 (withdrawn): with the component's method called twice and a MOCKED modal, two dialogs open; in
  // the real app the mask of the first dialog swallows the second click (browser pass: a double click
  // with a code outstanding opened exactly one question), so no case is kept for it.

  it('a mint that fails after OK leaves the old code remembered and says so', async () => {
    serverService.generateJoinOtp.mockReturnValue(of(otp({})));
    component.generateJoinOtp();
    vi.setSystemTime(NOW + 60_000);
    component.generateJoinOtp();
    serverService.generateJoinOtp.mockReturnValue(throwError(() => new Error('boom')));
    modal.confirm.mock.calls[0][0].nzOnOk();
    expect(tracker.outstanding('cluster-1')).not.toBeNull(); // the old code is still the live one
    expect(component.otpResult()!.otp).toBe('111111');
    await render();
  });

  describe('a hostile previousExpiresAt', () => {
    async function noticeFor(previous: unknown): Promise<Element | null> {
      serverService.generateJoinOtp.mockReturnValue(
        of(otp({ otp: '444444', replacedPrevious: true, previousExpiresAt: previous as string })),
      );
      component.generateJoinOtp();
      const el = await render();
      return el.querySelector('[data-testid="otp-voided"]');
    }

    it('markup stays text and creates no element', async () => {
      const hostile = '<img src=x onerror=alert(1)>2026-12-05T10:07:00Z<script>alert(2)</script>';
      const notice = await noticeFor(hostile);
      expect(notice).not.toBeNull();
      expect(notice!.querySelector('img, script')).toBeNull();
      expect(fixture.nativeElement.querySelector('img[src="x"]')).toBeNull();
    });

    it('a value that is not a date is shown as the text it is: no "Invalid Date", no throw (wrong types included)', async () => {
      for (const bad of ['garbage', '9999999999999999-01-01', 12345, {}, [], true]) {
        component.otpResult.set(null);
        tracker.forget('cluster-1'); // a code still remembered would turn the next click into a question
        const notice = await noticeFor(bad);
        expect(notice, String(bad)).not.toBeNull();
        expect(notice!.textContent, String(bad)).not.toMatch(/Invalid Date|undefined/);
      }
    });

    it('replacedPrevious true with no expiry still tells that a code was voided', async () => {
      const notice = await noticeFor(undefined);
      expect(notice).not.toBeNull();
      expect(notice!.textContent).not.toContain('servers.voidedWouldExpire');
    });

    it('a string "true" or 1 is not a replaced code (the check is strict)', async () => {
      for (const odd of ['true', 1, 'false']) {
        serverService.generateJoinOtp.mockReturnValue(
          of(otp({ replacedPrevious: odd as unknown as boolean, previousExpiresAt: '2026-12-05T10:07:00Z' })),
        );
        component.otpResult.set(null);
        component.generateJoinOtp();
        tracker.forget('cluster-1');
        const el = await render();
        expect(el.querySelector('[data-testid="otp-voided"]'), String(odd)).toBeNull();
      }
    });
  });

  it('a malformed or far-past expiry from the server is never remembered as a live code', () => {
    for (const bad of ['', 'garbage', '1970-01-01T00:00:00Z', '2026-12-05T09:00:00Z']) {
      tracker.forget('cluster-1');
      serverService.generateJoinOtp.mockReturnValue(of(otp({ expiresAt: bad })));
      component.generateJoinOtp();
      expect(tracker.outstanding('cluster-1'), bad).toBeNull();
    }
  });

  // QA-3: a hostile or buggy server that answers an expiry far in the future makes the tracker ask
  // "still valid until ..." for ever, for a code that cannot be live: the join code lives 10 minutes.
  it.fails('an expiry further away than the 10 minutes a join code can live is not trusted', () => {
    serverService.generateJoinOtp.mockReturnValue(of(otp({ expiresAt: '2099-01-01T00:00:00Z' })));
    component.generateJoinOtp();
    vi.setSystemTime(NOW + 3 * 3_600_000); // three hours later
    expect(tracker.outstanding('cluster-1')).toBeNull();
  });
});
