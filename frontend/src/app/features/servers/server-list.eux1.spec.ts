import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ComponentRef, provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { of, throwError } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { ServerListComponent } from './server-list.component';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import { JoinCodeTracker } from '../../core/api/join-code-tracker.service';
import { OtpResponse, Server } from '../../core/models/server.model';

/**
 * VEZHA-208 E-UX1, the Servers page. Finding 6: a server with no licence is online with
 * `ingestMode: Active` but its agent sends nothing, so the row must not say "Active"/"Running".
 * Finding 7: a cluster holds ONE join code; minting a second voids the first, so the page asks first
 * (age and expiry, never the old code) and tells afterwards when the server says it voided one.
 * Finding 8: the command carries the code in VEZHA_OTP, not in `--otp`.
 *
 * Planted failures: skip the confirm; show the old code in the dialog; mint on Cancel; draw the
 * licence-less server as Running; forget to remember the new code; keep the old code on the card
 * when the server says it was replaced.
 */
const NOW = Date.parse('2026-12-05T10:00:00Z');

function server(over: Partial<Server>): Server {
  return {
    id: 'srv-1',
    clusterId: 'cluster-1',
    name: 'web-01',
    hostname: 'web-01.example.com',
    os: 'Linux',
    pinnedIp: null,
    platformPaused: false,
    ingestMode: 'Active',
    createdAt: '2026-12-01T00:00:00Z',
    effectiveLicenseLevel: '360',
    alias: null,
    agentVersion: '0.2.0',
    latestAgentVersion: '0.2.0',
    arch: 'x86_64',
    lastIp: null,
    ...over,
  };
}

function otp(over: Partial<OtpResponse>): OtpResponse {
  return { otp: '111111', expiresAt: '2026-12-05T10:10:00Z', serverId: null, ...over };
}

describe('ServerListComponent, VEZHA-208 E-UX1', () => {
  let fixture: ComponentFixture<ServerListComponent>;
  let component: ServerListComponent;
  let ref: ComponentRef<ServerListComponent>;
  let serverService: { getByCluster: ReturnType<typeof vi.fn>; generateJoinOtp: ReturnType<typeof vi.fn>; generateReconnectOtp: ReturnType<typeof vi.fn> };
  let modal: { confirm: ReturnType<typeof vi.fn>; info: ReturnType<typeof vi.fn> };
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
    serverService.getByCluster.mockReturnValue(of([server({})]));
    modal = { confirm: vi.fn(), info: vi.fn() };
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
        { provide: NzMessageService, useValue: { success: vi.fn(), error: vi.fn() } },
        { provide: NzModalService, useValue: modal },
      ],
    }).compileComponents();
    fixture = TestBed.createComponent(ServerListComponent);
    component = fixture.componentInstance;
    ref = fixture.componentRef;
    ref.setInput('id', 'cluster-1');
    tracker = TestBed.inject(JoinCodeTracker);
  });

  afterEach(() => vi.useRealTimers());

  // -- finding 6 -------------------------------------------------------------------------------

  describe('a server whose agent is told to ignore its stream', () => {
    it('is not drawn as Active or Running: it says licence required and not ingesting, with the link', async () => {
      serverService.getByCluster.mockReturnValue(
        of([server({ ingestBlockedReason: 'licenceRequired', effectiveLicenseLevel: '' })]),
      );
      const el = await render();
      const row = el.querySelector('tr.server-card')!;
      expect(row.querySelector('app-ingest-state [data-ingest-kind]')!.getAttribute('data-ingest-kind')).toBe('licenceRequired');
      expect(row.querySelector('[data-testid="licences-link"]')).not.toBeNull();
      // the status column is not a green Running either
      expect(row.querySelector('[data-testid="not-ingesting-status"]')).not.toBeNull();
      expect(row.textContent).not.toContain('servers.running');
      expect(row.textContent).not.toContain('Active');
      expect(row.querySelector('nz-tag.ant-tag-green')).toBeNull();
    });

    it('a licensed server keeps the green Running and "ingesting"', async () => {
      const el = await render();
      const row = el.querySelector('tr.server-card')!;
      expect(row.querySelector('[data-ingest-kind]')!.getAttribute('data-ingest-kind')).toBe('ingesting');
      expect(row.textContent).toContain('servers.running');
      expect(row.querySelector('[data-testid="not-ingesting-status"]')).toBeNull();
      expect(row.querySelector('[data-testid="licences-link"]')).toBeNull();
    });

    it('a paused server stays Paused (red), not "not ingesting" twice', async () => {
      serverService.getByCluster.mockReturnValue(of([server({ platformPaused: true, ingestBlockedReason: 'platformPaused' })]));
      const el = await render();
      const row = el.querySelector('tr.server-card')!;
      expect(row.textContent).toContain('servers.paused');
      expect(row.querySelector('[data-testid="not-ingesting-status"]')).toBeNull();
    });

    it('the ingest column sorts the healthy servers first and the licence-less ones last', () => {
      const ok = server({ id: 'a' });
      const noLicence = server({ id: 'b', ingestBlockedReason: 'licenceRequired' });
      const paused = server({ id: 'c', platformPaused: true });
      const sorted = [noLicence, paused, ok].sort(component.sortByIngestMode).map((s) => s.id);
      expect(sorted).toEqual(['a', 'c', 'b']);
    });
  });

  // -- finding 7 -------------------------------------------------------------------------------

  describe('minting a join code over one that is still valid', () => {
    function confirmed(): { nzOnOk: () => void; nzContent: string; nzTitle: string; nzOkText: string } {
      expect(modal.confirm).toHaveBeenCalledTimes(1);
      return modal.confirm.mock.calls[0][0];
    }

    it('the first code is minted at once, with no question, and remembered', () => {
      serverService.generateJoinOtp.mockReturnValue(of(otp({})));
      component.generateJoinOtp();
      expect(modal.confirm).not.toHaveBeenCalled();
      expect(serverService.generateJoinOtp).toHaveBeenCalledTimes(1);
      expect(component.otpResult()!.otp).toBe('111111');
      expect(tracker.outstanding('cluster-1')).not.toBeNull();
    });

    it('a second code asks first: nothing is minted until the operator agrees', () => {
      serverService.generateJoinOtp.mockReturnValue(of(otp({})));
      component.generateJoinOtp();
      serverService.generateJoinOtp.mockClear();
      vi.setSystemTime(NOW + 200_000); // 3 min 20 s later
      component.generateJoinOtp();
      expect(serverService.generateJoinOtp).not.toHaveBeenCalled();
      const dialog = confirmed();
      expect(dialog.nzTitle).toBe('servers.voidJoinCode.title');
      expect(dialog.nzOkText).toBe('servers.voidJoinCode.confirm');
      serverService.generateJoinOtp.mockReturnValue(of(otp({ otp: '222222', replacedPrevious: true })));
      dialog.nzOnOk();
      expect(serverService.generateJoinOtp).toHaveBeenCalledTimes(1);
      expect(component.otpResult()!.otp).toBe('222222');
    });

    it('the question shows the age and the expiry of the old code and never the code itself', () => {
      serverService.generateJoinOtp.mockReturnValue(of(otp({ otp: '987654' })));
      component.generateJoinOtp();
      vi.setSystemTime(NOW + 200_000);
      // with no text loaded the translate service answers the key: the PARAMETERS are what is checked
      const instant = vi.spyOn(TestBed.inject(TranslateService), 'instant');
      component.generateJoinOtp();
      const dialog = confirmed();
      const body = instant.mock.calls.find(([key]) => key === 'servers.voidJoinCode.body')!;
      const params = body[1] as { minutes: number; seconds: number; until: string };
      expect(params.minutes).toBe(3);
      expect(params.seconds).toBe(20);
      expect(params.until).toBe(new Date('2026-12-05T10:10:00Z').toLocaleTimeString());
      // neither the old code nor the one the first mint returned is anywhere in what the dialog shows
      const everything = JSON.stringify([dialog, instant.mock.calls]);
      expect(everything).not.toContain('987654');
    });

    it('Cancel mints nothing (no nzOnOk call, no request) and leaves the old code on the card', () => {
      serverService.generateJoinOtp.mockReturnValue(of(otp({})));
      component.generateJoinOtp();
      serverService.generateJoinOtp.mockClear();
      component.generateJoinOtp();
      expect(serverService.generateJoinOtp).not.toHaveBeenCalled();
      expect(component.otpResult()!.otp).toBe('111111');
    });

    it('once the old code has expired there is nothing to void: no question', () => {
      serverService.generateJoinOtp.mockReturnValue(of(otp({})));
      component.generateJoinOtp();
      serverService.generateJoinOtp.mockClear();
      vi.setSystemTime(NOW + 11 * 60_000);
      serverService.generateJoinOtp.mockReturnValue(of(otp({ otp: '333333', expiresAt: '2026-12-05T10:21:00Z' })));
      component.generateJoinOtp();
      expect(modal.confirm).not.toHaveBeenCalled();
      expect(component.otpResult()!.otp).toBe('333333');
    });

    it('the memory is per cluster and survives the page: a new instance of the page asks as well', () => {
      serverService.generateJoinOtp.mockReturnValue(of(otp({})));
      component.generateJoinOtp();
      const again = TestBed.createComponent(ServerListComponent);
      again.componentRef.setInput('id', 'cluster-1');
      again.componentInstance.generateJoinOtp();
      expect(modal.confirm).toHaveBeenCalledTimes(1);
      const other = TestBed.createComponent(ServerListComponent);
      other.componentRef.setInput('id', 'cluster-2');
      serverService.generateJoinOtp.mockClear();
      other.componentInstance.generateJoinOtp();
      expect(modal.confirm).toHaveBeenCalledTimes(1); // no new question for another cluster
      expect(serverService.generateJoinOtp).toHaveBeenCalledWith('cluster-2');
    });

    it('a failed mint is not remembered as a code', () => {
      serverService.generateJoinOtp.mockReturnValue(throwError(() => new Error('x')));
      component.generateJoinOtp();
      expect(tracker.outstanding('cluster-1')).toBeNull();
    });

    it('a reconnect code does not touch the join code memory and asks nothing', () => {
      serverService.generateJoinOtp.mockReturnValue(of(otp({})));
      component.generateJoinOtp();
      serverService.generateReconnectOtp.mockReturnValue(of(otp({ otp: '555555', serverId: 'srv-1' })));
      component.generateReconnectOtp('srv-1');
      expect(modal.confirm).not.toHaveBeenCalled();
      expect(tracker.outstanding('cluster-1')).not.toBeNull();
    });
  });

  describe('what the server says about the code it voided', () => {
    it('shows a notice with the old expiry, never the old code, when the answer says a code was replaced', async () => {
      serverService.generateJoinOtp.mockReturnValue(
        of(otp({ otp: '444444', replacedPrevious: true, previousExpiresAt: '2026-12-05T10:07:00Z' })),
      );
      component.generateJoinOtp();
      const el = await render();
      const notice = el.querySelector('[data-testid="otp-voided"]')!;
      expect(notice).not.toBeNull();
      expect(notice.getAttribute('role')).toBe('status');
      expect(notice.textContent).toContain('servers.voidedNotice');
      expect(notice.textContent).toContain('servers.voidedWouldExpire');
    });

    it('no notice when nothing was voided, when the answer does not say, and for a reconnect code', async () => {
      for (const answer of [
        otp({ replacedPrevious: false }),
        otp({}),
        otp({ serverId: 'srv-1', replacedPrevious: true }),
      ]) {
        serverService.generateJoinOtp.mockReturnValue(of(answer));
        serverService.generateReconnectOtp.mockReturnValue(of(answer));
        component.otpResult.set(null);
        if (answer.serverId) component.generateReconnectOtp('srv-1');
        else component.generateJoinOtp();
        tracker.forget('cluster-1');
        const el = await render();
        expect(el.querySelector('[data-testid="otp-voided"]'), JSON.stringify(answer)).toBeNull();
      }
    });
  });

  // -- finding 8 -------------------------------------------------------------------------------

  it('the card shows the command with the code in VEZHA_OTP and no --otp flag', async () => {
    serverService.generateJoinOtp.mockReturnValue(of(otp({ otp: '246810' })));
    component.generateJoinOtp();
    const el = await render();
    const command = el.querySelector('.join-command')!.textContent ?? '';
    expect(command).toContain("VEZHA_OTP='246810' vezha-agent join");
    expect(command).toContain('--cluster-id cluster-1');
    expect(command).not.toMatch(/--otp(\s|$)/);
  });
});
