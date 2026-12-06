import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { Subject, of, throwError } from 'rxjs';
import { HttpErrorResponse } from '@angular/common/http';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { TranslateModule } from '@ngx-translate/core';
import { ServerListComponent } from './server-list.component';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import { OtpResponse, Server } from '../../core/models/server.model';

/**
 * VEZHA-208 E-UX2, the Servers page, three findings of the E-UX1 QA:
 * F-2: a double click on "Generate Join OTP" sends ONE mint, and the card never shows a code that a
 * mint in flight is about to void; F-6/F-11: a server of a blocked owner, or whose licence could not
 * be read, never draws a green "Ingesting" or "Running"; F-3: the table scrolls inside its own box.
 *
 * Planted failures: no in-flight guard; the guard not released on an error; the button not disabled;
 * the card keeps drawing the old code while the new one is made; the reconnect mint not guarded; the
 * owner-blocked row drawn green; the failed-lookup row drawn green; the table without its scroll box.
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

describe('ServerListComponent, VEZHA-208 E-UX2', () => {
  let fixture: ComponentFixture<ServerListComponent>;
  let component: ServerListComponent;
  let servers: Server[];
  let serverService: {
    getByCluster: ReturnType<typeof vi.fn>;
    generateJoinOtp: ReturnType<typeof vi.fn>;
    generateReconnectOtp: ReturnType<typeof vi.fn>;
  };
  let modal: { confirm: ReturnType<typeof vi.fn>; info: ReturnType<typeof vi.fn> };
  let message: { success: ReturnType<typeof vi.fn>; error: ReturnType<typeof vi.fn> };

  async function render(): Promise<HTMLElement> {
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  }

  const button = (el: HTMLElement) =>
    el.querySelector('[data-testid="generate-join-otp"]') as HTMLButtonElement;

  beforeEach(async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(NOW);
    servers = [server({})];
    serverService = { getByCluster: vi.fn(), generateJoinOtp: vi.fn(), generateReconnectOtp: vi.fn() };
    serverService.getByCluster.mockImplementation(() => of(servers));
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
  });

  afterEach(() => vi.useRealTimers());

  describe('F-2: one mint at a time', () => {
    it('a double click on the button sends ONE mint, and the button is disabled while it is in flight', async () => {
      const first = new Subject<OtpResponse>();
      serverService.generateJoinOtp.mockReturnValue(first);
      const el = await render();
      button(el).click();
      await render();
      expect(button(el).disabled).toBe(true);
      button(el).click(); // a disabled button sends no click, and the method itself refuses as well
      component.generateJoinOtp();
      expect(serverService.generateJoinOtp).toHaveBeenCalledTimes(1);
      first.next(otp({}));
      first.complete();
      await render();
      expect(button(el).disabled).toBe(false);
      expect(el.querySelector('.otp-display')!.textContent).toBe('111111');
    });

    it('a mint that fails releases the guard: the next click mints again', async () => {
      serverService.generateJoinOtp.mockReturnValueOnce(
        throwError(() => new HttpErrorResponse({ status: 500, error: { message: 'boom' } })),
      );
      serverService.generateJoinOtp.mockReturnValueOnce(of(otp({ otp: '222222' })));
      const el = await render();
      component.generateJoinOtp();
      expect(message.error).toHaveBeenCalledTimes(1);
      await render();
      expect(button(el).disabled).toBe(false);
      component.generateJoinOtp();
      expect(serverService.generateJoinOtp).toHaveBeenCalledTimes(2);
      await render();
      expect(el.querySelector('.otp-display')!.textContent).toBe('222222');
    });

    it('while a new join code is made the card does not draw the old one (it is about to be voided)', async () => {
      serverService.generateJoinOtp.mockReturnValueOnce(of(otp({ otp: '111111' })));
      const el = await render();
      component.generateJoinOtp();
      await render();
      expect(el.querySelector('.otp-display')!.textContent).toBe('111111');

      // the operator confirms the question: the replacement is in flight
      const second = new Subject<OtpResponse>();
      serverService.generateJoinOtp.mockReturnValueOnce(second);
      component.generateJoinOtp();
      modal.confirm.mock.calls[0][0].nzOnOk();
      await render();
      expect(el.querySelector('[data-testid="otp-replacing"]')).not.toBeNull();
      expect(el.textContent).not.toContain('111111');
      expect(el.querySelector('.join-command')).toBeNull();
      expect(el.querySelector('.copy-btn')).toBeNull();

      second.next(otp({ otp: '333333', replacedPrevious: true, previousExpiresAt: '2026-12-05T10:10:00Z' }));
      second.complete();
      await render();
      expect(el.querySelector('[data-testid="otp-replacing"]')).toBeNull();
      expect(el.querySelector('.otp-display')!.textContent).toBe('333333');
      expect(el.textContent).not.toContain('111111');
    });

    it('a replacement that fails brings the old code back (the server refused, so it is still the live one)', async () => {
      serverService.generateJoinOtp.mockReturnValueOnce(of(otp({ otp: '111111' })));
      const el = await render();
      component.generateJoinOtp();
      serverService.generateJoinOtp.mockReturnValueOnce(
        throwError(() => new HttpErrorResponse({ status: 503 })),
      );
      component.generateJoinOtp();
      modal.confirm.mock.calls[0][0].nzOnOk();
      await render();
      expect(el.querySelector('[data-testid="otp-replacing"]')).toBeNull();
      expect(el.querySelector('.otp-display')!.textContent).toBe('111111');
    });

    it('a reconnect mint is one at a time too, and it blocks a join mint while it is in flight', async () => {
      const reconnect = new Subject<OtpResponse>();
      serverService.generateReconnectOtp.mockReturnValue(reconnect);
      serverService.generateJoinOtp.mockReturnValue(of(otp({})));
      await render();
      component.generateReconnectOtp('srv-1');
      component.generateReconnectOtp('srv-1');
      component.generateJoinOtp();
      expect(serverService.generateReconnectOtp).toHaveBeenCalledTimes(1);
      expect(serverService.generateJoinOtp).not.toHaveBeenCalled();
      reconnect.next(otp({ otp: '555555', serverId: 'srv-1' }));
      reconnect.complete();
      expect(component.otpResult()!.otp).toBe('555555');
      component.generateJoinOtp();
      expect(serverService.generateJoinOtp).toHaveBeenCalledTimes(1);
    });

    it('a mint of another cluster does not block this one, and its answer is not drawn here', async () => {
      const slow = new Subject<OtpResponse>();
      serverService.generateJoinOtp.mockReturnValueOnce(slow);
      await render();
      component.generateJoinOtp(); // for cluster-1, in flight
      fixture.componentRef.setInput('id', 'cluster-2');
      await render();
      expect(component.minting()).toBe(false);
      serverService.generateJoinOtp.mockReturnValueOnce(of(otp({ otp: '777777' })));
      component.generateJoinOtp();
      expect(serverService.generateJoinOtp).toHaveBeenCalledTimes(2);
      slow.next(otp({ otp: '888888' })); // the old cluster's answer lands late
      slow.complete();
      expect(component.otpResult()!.otp).toBe('777777');
    });
  });

  describe('F-6 / F-11: no green state for a server that does not ingest or is not known to', () => {
    const rows = async (list: Server[]) => {
      servers = list;
      const el = await render();
      return Array.from(el.querySelectorAll('tbody tr.server-card'));
    };

    it('a server of a blocked owner is drawn as refused, with no green tag in the row', async () => {
      const [row] = await rows([server({ ingestBlockedReason: 'ownerBlocked' })]);
      expect(row.querySelector('[data-ingest-kind]')!.getAttribute('data-ingest-kind')).toBe('ownerBlocked');
      expect(row.textContent).not.toContain('servers.running');
      expect(row.textContent).not.toContain('servers.ingestState.ingesting');
      expect(row.querySelector('nz-tag.ant-tag-green')).toBeNull();
      expect(row.querySelector('[data-testid="not-ingesting-status"]')).not.toBeNull();
    });

    it('a server whose licence could not be read is drawn as unknown, not as running and not as ingesting', async () => {
      const [row] = await rows([server({ ingestBlockedReason: 'licenceUnknown' })]);
      expect(row.querySelector('[data-ingest-kind]')!.getAttribute('data-ingest-kind')).toBe('unknown');
      expect(row.textContent).not.toContain('servers.running');
      expect(row.textContent).not.toContain('servers.ingestState.ingesting');
      expect(row.querySelector('nz-tag.ant-tag-green')).toBeNull();
      expect(row.querySelector('[data-testid="unknown-status"]')!.textContent).toContain(
        'servers.ingestState.unknown',
      );
    });

    it('a healthy server is still green, and the list sorts the refused one last', async () => {
      const list = [
        server({ id: 'a', name: 'a-owner', ingestBlockedReason: 'ownerBlocked' }),
        server({ id: 'b', name: 'b-ok' }),
        server({ id: 'c', name: 'c-licence', ingestBlockedReason: 'licenceRequired' }),
      ];
      const [ok] = await rows([list[1]]);
      expect(ok.querySelector('nz-tag.ant-tag-green')).not.toBeNull();
      const sorted = [...list].sort(component.sortByIngestMode).map((s) => s.id);
      expect(sorted).toEqual(['b', 'c', 'a']);
    });
  });

  describe('F-3: the table scrolls inside its own box', () => {
    it('the table is inside the scroll box, and the box is a horizontal scroll container no wider than its parent', async () => {
      const el = await render();
      const box = el.querySelector('[data-testid="servers-table-scroll"]') as HTMLElement;
      expect(box).not.toBeNull();
      expect(box.querySelector('nz-table')).not.toBeNull();
      const css = getComputedStyle(box);
      expect(css.overflowX).toBe('auto');
      expect(css.maxWidth).toBe('100%');
    });
  });
});
