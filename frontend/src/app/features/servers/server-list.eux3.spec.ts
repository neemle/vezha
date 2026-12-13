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
import { RealOtpAnswers, REDACTED_SERVER, loadRealOtpAnswers } from '../../core/api/testing/real-otp-answers.testing';

/**
 * VEZHA-208 E-UX3 (Q2, Q3 and the mutants the E-UX2 QA left alive): the code card of the Servers page.
 *
 * Q2: the page decides the KIND of a code (join or reconnect) from what it asked for, never from the
 * answer alone, and every answer used here is the REAL answer of the backend (read from its golden
 * transcripts, see `real-otp-answers.testing.ts`), not a hand-typed mock: the mocks of E-UX1/E-UX2 had a
 * `serverId` the backend did not send. A reconnect code is never drawn with a join command.
 * Q3: a mint of the OTHER kind does not touch the code on the card, so that code stays drawn.
 */
function server(id: string): Server {
  return {
    id,
    clusterId: 'cluster-1',
    name: id,
    hostname: id + '.example.com',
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
  };
}

describe('ServerListComponent, VEZHA-208 E-UX3: the code card against the real answers of the backend', () => {
  let fixture: ComponentFixture<ServerListComponent>;
  let component: ServerListComponent;
  let real: RealOtpAnswers;
  let modal: { confirm: ReturnType<typeof vi.fn>; info: ReturnType<typeof vi.fn> };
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
  const title = (el: HTMLElement) => el.querySelector('.otp-card .ant-card-head-title')?.textContent ?? '';
  const command = (el: HTMLElement) => el.querySelector('.join-command')?.textContent ?? '';
  const drawnCode = (el: HTMLElement) => el.querySelector('.otp-display')?.textContent ?? null;

  beforeAll(async () => {
    real = await loadRealOtpAnswers();
  });

  beforeEach(async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.parse('2026-12-05T10:00:00Z'));
    modal = { confirm: vi.fn(), info: vi.fn() };
    serverService = { getByCluster: vi.fn(), generateJoinOtp: vi.fn(), generateReconnectOtp: vi.fn() };
    serverService.getByCluster.mockImplementation(() => of([server('srv-1'), server('srv-2')]));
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
    fixture.componentRef.setInput('id', 'cluster-1');
  });

  afterEach(() => vi.useRealTimers());

  describe('the contract: what the real answers carry (a failure here means the backend changed under the page)', () => {
    it('the real reconnect answer names the server and has no join-only field', () => {
      expect(Object.keys(real.reconnectRaw).sort()).toEqual(['expiresAt', 'otp', 'serverId']);
      expect(real.reconnectRaw['serverId']).toBe(REDACTED_SERVER);
    });

    it('the real join answer has no serverId: a join code belongs to the cluster', () => {
      expect(Object.keys(real.joinRaw)).not.toContain('serverId');
      expect(Object.keys(real.joinRaw)).toEqual(expect.arrayContaining(['expiresAt', 'otp']));
    });

    it('the fields the card needs are in the real answers: the code and its expiry, and the server of a reconnect code', () => {
      for (const answer of [real.join(), real.reconnect('srv-1')]) {
        expect(typeof answer.otp).toBe('string');
        expect(answer.otp.length).toBeGreaterThan(0);
        expect(Number.isNaN(Date.parse(answer.expiresAt))).toBe(false);
      }
      expect(real.reconnect('srv-1').serverId).toBe('srv-1');
    });
  });

  describe('Q2: the kind of the card', () => {
    it('the real reconnect answer is drawn as a RECONNECT card with the reconnect command of that server', async () => {
      serverService.generateReconnectOtp.mockReturnValue(of(real.reconnect('srv-2', 'RECO00000002')));
      const el = await render();
      component.generateReconnectOtp('srv-2');
      await render();
      expect(title(el)).toContain('servers.reconnectOtp');
      expect(drawnCode(el)).toBe('RECO00000002');
      expect(command(el)).toContain('vezha-agent reconnect');
      expect(command(el)).toContain('--server-id srv-2');
      expect(command(el)).not.toContain('vezha-agent join');
      expect(command(el)).not.toContain('--cluster-id');
    });

    it('a reconnect answer WITHOUT serverId (a backend before E-UX3) is still the reconnect card of the server that was asked about', async () => {
      const { serverId: _dropped, ...old } = real.reconnect('srv-1');
      serverService.generateReconnectOtp.mockReturnValue(of(old));
      const el = await render();
      component.generateReconnectOtp('srv-1');
      await render();
      expect(title(el)).toContain('servers.reconnectOtp');
      expect(command(el)).toContain('--server-id srv-1');
      expect(command(el)).not.toContain('vezha-agent join');
    });

    it('a reconnect answer that names ANOTHER server is the card of the server the page asked about (the page never builds a command for a server it did not ask for)', async () => {
      serverService.generateReconnectOtp.mockReturnValue(of(real.reconnect('srv-2')));
      const el = await render();
      component.generateReconnectOtp('srv-1');
      await render();
      expect(command(el)).toContain('--server-id srv-1');
      expect(command(el)).not.toContain('srv-2');
    });

    it('the real join answer is the JOIN card with the join command of this cluster', async () => {
      serverService.generateJoinOtp.mockReturnValue(of(real.join('JOIN00000001')));
      const el = await render();
      component.generateJoinOtp();
      await render();
      expect(title(el)).toContain('servers.joinOtp');
      expect(command(el)).toContain('vezha-agent join');
      expect(command(el)).toContain('--cluster-id cluster-1');
      expect(command(el)).not.toContain('--server-id');
    });

    it('a join answer that carries a serverId is still the join card (the card never trusts the answer alone)', async () => {
      serverService.generateJoinOtp.mockReturnValue(of({ ...real.join('JOIN00000001'), serverId: 'srv-1' }));
      const el = await render();
      component.generateJoinOtp();
      await render();
      expect(title(el)).toContain('servers.joinOtp');
      expect(command(el)).toContain('vezha-agent join');
    });
  });

  describe('Q3 and the mint in flight: only a mint of the SAME code hides the code on the card', () => {
    const replacing = (el: HTMLElement) => el.querySelector('[data-testid="otp-replacing"]');

    it('a reconnect mint in flight leaves a join code drawn (the code is live)', async () => {
      serverService.generateJoinOtp.mockReturnValue(of(real.join('JOIN00000001')));
      const inFlight = new Subject<OtpResponse>();
      serverService.generateReconnectOtp.mockReturnValue(inFlight);
      const el = await render();
      component.generateJoinOtp();
      await render();
      component.generateReconnectOtp('srv-1');
      await render();
      expect(component.minting()).toBe(true);
      expect(replacing(el)).toBeNull();
      expect(drawnCode(el)).toBe('JOIN00000001');
      inFlight.complete();
    });

    it('a join mint in flight hides the join code on the card (it is about to be voided)', async () => {
      serverService.generateJoinOtp.mockReturnValueOnce(of(real.join('JOIN00000001')));
      const el = await render();
      component.generateJoinOtp();
      await render();
      serverService.generateJoinOtp.mockReturnValueOnce(new Subject<OtpResponse>());
      component.generateJoinOtp(); // a live code is outstanding: the operator is asked first
      modal.confirm.mock.calls[0][0].nzOnOk();
      await render();
      expect(replacing(el)).not.toBeNull();
      expect(drawnCode(el)).toBeNull();
    });

    it('a join mint in flight leaves a RECONNECT code on the card drawn (a join mint voids no reconnect code)', async () => {
      serverService.generateReconnectOtp.mockReturnValue(of(real.reconnect('srv-1', 'RECO00000001')));
      const el = await render();
      component.generateReconnectOtp('srv-1');
      await render();
      serverService.generateJoinOtp.mockReturnValue(new Subject<OtpResponse>());
      component.generateJoinOtp();
      await render();
      expect(component.minting()).toBe(true);
      expect(replacing(el)).toBeNull();
      expect(drawnCode(el)).toBe('RECO00000001');
      expect(command(el)).toContain('vezha-agent reconnect');
    });

    it('a reconnect mint for the SAME server hides the code on the card (it is about to be voided), for ANOTHER server it does not', async () => {
      serverService.generateReconnectOtp.mockReturnValueOnce(of(real.reconnect('srv-1', 'RECO00000001')));
      const el = await render();
      component.generateReconnectOtp('srv-1');
      await render();
      const other = new Subject<OtpResponse>();
      serverService.generateReconnectOtp.mockReturnValueOnce(other);
      component.generateReconnectOtp('srv-2');
      await render();
      expect(replacing(el)).toBeNull();
      expect(drawnCode(el)).toBe('RECO00000001');
      other.complete();
      await render();
      expect(component.minting()).toBe(false);

      serverService.generateReconnectOtp.mockReturnValueOnce(new Subject<OtpResponse>());
      component.generateReconnectOtp('srv-1');
      await render();
      expect(replacing(el)).not.toBeNull();
      expect(drawnCode(el)).toBeNull();
    });
  });

  describe('a mint of another cluster, answered late (the stale-answer guard of the reconnect mint)', () => {
    it('a reconnect answer that lands after the page moved to another cluster is not drawn on its card', async () => {
      const slow = new Subject<OtpResponse>();
      serverService.generateReconnectOtp.mockReturnValueOnce(slow);
      const el = await render();
      component.generateReconnectOtp('srv-1'); // for cluster-1, in flight
      fixture.componentRef.setInput('id', 'cluster-2');
      await render();
      expect(component.minting()).toBe(false);
      slow.next(real.reconnect('srv-1', 'LATE00000001'));
      slow.complete();
      await render();
      expect(component.otpResult()).toBeNull();
      expect(el.querySelector('.otp-card')).toBeNull();
    });

    it('and it does not replace the card that cluster-2 shows by then', async () => {
      const slow = new Subject<OtpResponse>();
      serverService.generateReconnectOtp.mockReturnValueOnce(slow);
      await render();
      component.generateReconnectOtp('srv-1');
      fixture.componentRef.setInput('id', 'cluster-2');
      await render();
      serverService.generateJoinOtp.mockReturnValueOnce(of(real.join('JOIN00000002')));
      component.generateJoinOtp();
      slow.next(real.reconnect('srv-1', 'LATE00000001'));
      slow.complete();
      expect(component.otpResult()!.otp).toBe('JOIN00000002');
    });
  });
});
