import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, signal } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { of } from 'rxjs';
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
 * VEZHA-208 E-UX2 (F-11 of the E-UX1 QA), the licence alert of the server page: the sentence "a free trial
 * goes to the first server of a customer only" is right for a server that never had a licence and wrong
 * for one whose own licence (its trial included) has ended; that server is told its licence is no longer
 * active instead. Planted failures: the trial sentence for a server with assignments; the "ended" sentence
 * for one without; both at once.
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

const ended: ServerLicenseAssignment = {
  id: 'a-1',
  serverId: 'server-2',
  licenseId: 'l-1',
  activatesAt: '2026-10-01T00:00:00Z',
  deactivatedAt: null,
  isPending: false,
  level: 'Total',
  durationMonths: 1,
  endDate: '2026-11-01T00:00:00Z',
};

describe('ServerDetailComponent, VEZHA-208 E-UX2', () => {
  async function render(assignments: ServerLicenseAssignment[]): Promise<HTMLElement> {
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
            getLicenseAssignments: vi.fn().mockReturnValue(of(assignments)),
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
    const fixture: ComponentFixture<ServerDetailComponent> = TestBed.createComponent(ServerDetailComponent);
    fixture.componentRef.setInput('clusterId', 'cluster-1');
    fixture.componentRef.setInput('id', row.id);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  }

  const alertText = (el: HTMLElement) =>
    el.querySelector('[data-testid="licence-required-alert"]')!.textContent ?? '';

  it('a server that never had a licence is told about the trial of the first server', async () => {
    const el = await render([]);
    expect(alertText(el)).toContain('servers.licenceRequired.trial');
    expect(alertText(el)).not.toContain('servers.licenceRequired.ended');
    expect(el.querySelector('[data-testid="licence-ended"]')).toBeNull();
  });

  it("a server whose own licence has ended is told that, and nothing about the first server's trial", async () => {
    const el = await render([ended]);
    expect(alertText(el)).toContain('servers.licenceRequired.ended');
    expect(alertText(el)).not.toContain('servers.licenceRequired.trial');
    expect(el.querySelector('[data-testid="licence-ended"]')).not.toBeNull();
  });
});
