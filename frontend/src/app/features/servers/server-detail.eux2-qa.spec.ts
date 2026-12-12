import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, signal } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { NEVER, Observable, config, of, throwError } from 'rxjs';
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
 * VEZHA-208 E-UX2 QA, the licence alert of the server page, F-11 (a): "this server never had a licence, a
 * trial goes to the first server only" is chosen by `assignments().length === 0`, and `assignments` is an
 * empty signal until the answer of `getLicenseAssignments` arrives; the load has no error handler. So a
 * server whose own licence has ended is told the first-server-trial sentence (a claim about its past that
 * is false) while the list is on its way, and for good when that call fails. Two expected failures.
 * FIXED in E-UX3 (Q8): both are plain cases now (the page keeps a tri-state: loading, loaded, failed).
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

describe('ServerDetailComponent, VEZHA-208 E-UX2 QA: the assignments are not known yet, or could not be read', () => {
  async function render(assignments: Observable<ServerLicenseAssignment[]>): Promise<HTMLElement> {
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
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  }

  const alertText = (el: HTMLElement) =>
    el.querySelector('[data-testid="licence-required-alert"]')!.textContent ?? '';

  it('QA-3: while the assignments are on their way the alert says nothing about whether the server ever had a licence', async () => {
    const el = await render(NEVER);
    expect(alertText(el)).not.toContain('servers.licenceRequired.trial');
    expect(alertText(el)).not.toContain('servers.licenceRequired.ended');
  });

  it('QA-3: when the assignments could not be read the alert does not claim that the server never had a licence', async () => {
    // the page has no error handler on this call, so rxjs reports the error as an unhandled one (it would
    // be an uncaught exception of the whole test run): swallow that report for this case only
    const before = config.onUnhandledError;
    config.onUnhandledError = () => undefined;
    try {
      const el = await render(throwError(() => new Error('assignments: 500')));
      expect(alertText(el)).not.toContain('servers.licenceRequired.trial');
    } finally {
      config.onUnhandledError = before;
    }
  });
});
