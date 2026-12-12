import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, signal } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { NEVER, Observable, of, throwError } from 'rxjs';
import { NzModalService } from 'ng-zorro-antd/modal';
import { NzMessageService } from 'ng-zorro-antd/message';
import { TranslateModule } from '@ngx-translate/core';
import { ServerDetailComponent } from './server-detail.component';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import { McpApiService } from '../../core/api/mcp-api.service';
import { AuthService } from '../../core/auth/auth.service';
import { Server } from '../../core/models/server.model';
import { ServerLicenseAssignment } from '../../core/models/platform-admin.model';

/**
 * VEZHA-208 E-UX3 (Q8): the licence alert is told three things about the list of assignments: it is on its way,
 * it is an answer (empty or not), it could not be read. Only an ANSWER may say anything about the server's
 * licence history; "could not be read" says that it is not known. The two cases of the E-UX2 QA are in
 * `server-detail.eux2-qa.spec.ts`; these cover what they leave open (the notice itself, the recovery, and the
 * two sentences when the answer is there).
 */
const row: Server = {
  id: 'server-2',
  clusterId: 'cluster-1',
  name: 'web-02',
  hostname: 'web-02.example.com',
  os: 'Linux',
  pinnedIp: null,
  platformPaused: false,
  ingestMode: 'Active',
  createdAt: '2026-12-05T00:00:00Z',
  effectiveLicenseLevel: '',
  ingestBlockedReason: 'licenceRequired',
  alias: null,
  agentVersion: '0.2.0',
  latestAgentVersion: '0.2.0',
  arch: 'x86_64',
  lastIp: null,
};

const assignment = { id: 'a1', licenseId: 'l1aaaaaaaa', level: '360', durationMonths: 1 } as unknown as ServerLicenseAssignment;

async function render(assignments: Observable<ServerLicenseAssignment[]>): Promise<{ el: HTMLElement; detect: () => Promise<void> }> {
  await TestBed.configureTestingModule({
    imports: [ServerDetailComponent, TranslateModule.forRoot()],
    providers: [
      provideZonelessChangeDetection(),
      provideAnimationsAsync(),
      provideHttpClient(),
      provideRouter([]),
      {
        provide: ServerService,
        useValue: {
          getById: vi.fn().mockReturnValue(of(row)),
          getLicenseAssignments: vi.fn().mockReturnValue(assignments),
          getLicenseLog: vi.fn().mockReturnValue(of([])),
        },
      },
      { provide: ClusterService, useValue: { getMyRole: vi.fn().mockReturnValue(of({ role: 'Owner', isPlatformAdmin: false })) } },
      {
        provide: McpApiService,
        useValue: {
          getServerSettings: vi.fn().mockReturnValue(
            of({
              serverId: 'server-2', serverName: 'web-02', mode: 'off', effectiveMode: 'off', fullUntil: null,
              fullActive: false, roots: [], updatedAt: null, updatedBy: null, agentCapable: true,
              identityVerified: true, platformPaused: false,
            }),
          ),
        },
      },
      { provide: AuthService, useValue: { isPlatformAdmin: signal(false) } },
      { provide: NzModalService, useValue: { info: vi.fn() } },
      { provide: NzMessageService, useValue: { success: vi.fn(), error: vi.fn() } },
    ],
  }).compileComponents();
  const fixture = TestBed.createComponent(ServerDetailComponent);
  fixture.componentRef.setInput('clusterId', 'cluster-1');
  fixture.componentRef.setInput('id', row.id);
  const detect = async () => {
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
  };
  await detect();
  return { el: fixture.nativeElement as HTMLElement, detect };
}

const text = (el: HTMLElement) => el.querySelector('[data-testid="licence-required-alert"]')!.textContent ?? '';

describe('ServerDetailComponent, VEZHA-208 E-UX3: the licence alert and the assignments it may not have', () => {
  it('while the assignments are on their way the alert says neither sentence about the past and no "could not be read" notice', async () => {
    const { el } = await render(NEVER);
    expect(text(el)).toContain('servers.licenceRequired.body');
    expect(text(el)).not.toContain('servers.licenceRequired.trial');
    expect(text(el)).not.toContain('servers.licenceRequired.ended');
    expect(el.querySelector('[data-testid="licence-history-unknown"]')).toBeNull();
  });

  it('when the assignments could not be read the alert says so, and says neither sentence about the past', async () => {
    const { el } = await render(throwError(() => new Error('assignments: 500')));
    expect(el.querySelector('[data-testid="licence-history-unknown"]')!.textContent).toContain(
      'servers.licenceRequired.historyUnknown',
    );
    expect(text(el)).not.toContain('servers.licenceRequired.trial');
    expect(text(el)).not.toContain('servers.licenceRequired.ended');
  });

  it('an empty ANSWER is the first-server-trial sentence, an answer with a row is the ended sentence, and neither says "could not be read"', async () => {
    const empty = await render(of([]));
    expect(text(empty.el)).toContain('servers.licenceRequired.trial');
    expect(empty.el.querySelector('[data-testid="licence-history-unknown"]')).toBeNull();
    TestBed.resetTestingModule();
    const some = await render(of([assignment]));
    expect(text(some.el)).toContain('servers.licenceRequired.ended');
    expect(text(some.el)).not.toContain('servers.licenceRequired.trial');
    expect(some.el.querySelector('[data-testid="licence-history-unknown"]')).toBeNull();
  });
});
