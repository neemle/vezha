import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { Subject, of } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { TranslateModule } from '@ngx-translate/core';
import { ServerListComponent } from './server-list.component';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import { OtpResponse, Server } from '../../core/models/server.model';

/**
 * VEZHA-208 E-UX2 QA (found by the REAL e2e run, not by any unit test): the Servers page against the
 * answers the REAL backend gives.
 *
 * 1. `POST .../servers/{id}/reconnect-otp` answers `{"otp": "...", "expiresAt": "..."}`: it has NO
 *    `serverId` (the swagger `OtpResponse` has none either). The card decides "reconnect or join" by
 *    `otpResult().serverId`, so on the real stack a reconnect code is drawn as "Join OTP" with the JOIN
 *    command (`vezha-agent join --cluster-id ...`), and that command refuses the code
 *    (`[0x000C0002] Invalid or expired OTP`, measured against the real enrolment service). Every
 *    unit spec of the reconnect card mocks an answer WITH `serverId`, which the backend never sends.
 *    Pre-existing (VEZHA-232 "fixed" it against a mock); it sits in the code the E-UX2 mint guard
 *    changed, so it was recorded here as an expected failure until the page builds the card from what it
 *    asked for (the server id of the row) and not from what the answer carries.
 *    FIXED in E-UX3 (Q2): the marker (`it.fails`) is a plain case now; the backend also answers `serverId`
 *    since E-UX3, see `server-list.eux3.spec.ts` for the contract against the golden transcript.
 * 2. While a RECONNECT mint is in flight and a join code is on the card, the card says "Creating a new
 *    code. The code shown before is replaced and must not be used." A reconnect mint does not touch the
 *    join code (separate table, `server_reconnect_otps`): the code is still valid and the line tells the
 *    operator not to use a live code. Recorded as an expected failure. FIXED in E-UX3 (Q3): a plain case now.
 */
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

/** The body of the real answer of both mints: no `serverId`, no `replacedPrevious` on a reconnect code. */
function realAnswer(code: string): OtpResponse {
  return { otp: code, expiresAt: '2026-12-05T10:10:00Z' } as unknown as OtpResponse;
}

describe('ServerListComponent, VEZHA-208 E-UX2 QA: the answers the real backend gives', () => {
  let fixture: ComponentFixture<ServerListComponent>;
  let component: ServerListComponent;
  let serverService: {
    getByCluster: ReturnType<typeof vi.fn>;
    generateJoinOtp: ReturnType<typeof vi.fn>;
    generateReconnectOtp: ReturnType<typeof vi.fn>;
  };

  async function render(): Promise<HTMLElement> {
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  }

  beforeEach(async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.parse('2026-12-05T10:00:00Z'));
    serverService = { getByCluster: vi.fn(), generateJoinOtp: vi.fn(), generateReconnectOtp: vi.fn() };
    serverService.getByCluster.mockImplementation(() => of([server({})]));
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
        { provide: NzModalService, useValue: { confirm: vi.fn(), info: vi.fn() } },
      ],
    }).compileComponents();
    fixture = TestBed.createComponent(ServerListComponent);
    component = fixture.componentInstance;
    fixture.componentRef.setInput('id', 'cluster-1');
  });

  afterEach(() => vi.useRealTimers());

  it(
    'QA-1: a reconnect code as the real backend answers it (no serverId) is drawn as a RECONNECT card with a reconnect command',
    async () => {
      serverService.generateReconnectOtp.mockReturnValue(of(realAnswer('ABCDEF123456')));
      const el = await render();
      component.generateReconnectOtp('srv-1');
      await render();
      const title = el.querySelector('.otp-card .ant-card-head-title')!.textContent ?? '';
      const command = el.querySelector('.join-command')!.textContent ?? '';
      expect(title).toContain('servers.reconnectOtp');
      expect(command).toContain('vezha-agent reconnect');
      expect(command).not.toContain('vezha-agent join');
    },
  );

  it('QA-1 (the answer of the backend since E-UX3, with serverId): the card of a reconnect answer WITH serverId is the reconnect card', async () => {
    serverService.generateReconnectOtp.mockReturnValue(of({ ...realAnswer('ABCDEF123456'), serverId: 'srv-1' }));
    const el = await render();
    component.generateReconnectOtp('srv-1');
    await render();
    expect(el.querySelector('.otp-card .ant-card-head-title')!.textContent).toContain('servers.reconnectOtp');
    expect(el.querySelector('.join-command')!.textContent).toContain('vezha-agent reconnect');
  });

  it(
    'QA-2: while a reconnect mint is in flight the join code on the card (a different, still valid code) is not declared replaced',
    async () => {
      serverService.generateJoinOtp.mockReturnValue(of({ ...realAnswer('JOIN00000001'), replacedPrevious: false }));
      const inFlight = new Subject<OtpResponse>();
      serverService.generateReconnectOtp.mockReturnValue(inFlight);
      const el = await render();
      component.generateJoinOtp();
      await render();
      expect(el.querySelector('.otp-display')!.textContent).toBe('JOIN00000001');
      component.generateReconnectOtp('srv-1');
      await render();
      // the join code was not touched by the reconnect mint: it must still be drawn, and no line may say
      // that it "is replaced and must not be used"
      expect(el.querySelector('[data-testid="otp-replacing"]')).toBeNull();
      inFlight.complete();
    },
  );
});
