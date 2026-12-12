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

/**
 * VEZHA-208 E-UX1 (e2e finding 6), the server page: a server with no licence is online with
 * `ingestMode: Active`, but its agent sends nothing; the page says so, explains it (the free trial is
 * for the first server only) and points a platform admin at the licences of the server.
 * Planted failures: no alert; the alert for a licensed server; the admin link for a customer; "Active"
 * on the status line of a licence-less server.
 */
function server(over: Partial<Server>): Server {
  return {
    id: 'server-2',
    clusterId: 'cluster-1',
    name: 'web-02',
    hostname: 'web-02.example.com',
    os: 'Linux',
    pinnedIp: null,
    platformPaused: false,
    ingestMode: 'Active',
    createdAt: '2026-12-05T00:00:00Z',
    effectiveLicenseLevel: '360',
    alias: null,
    agentVersion: '0.2.0',
    latestAgentVersion: '0.2.0',
    arch: 'x86_64',
    lastIp: null,
    ...over,
  };
}

describe('ServerDetailComponent, VEZHA-208 E-UX1', () => {
  let fixture: ComponentFixture<ServerDetailComponent>;
  const platformAdmin = signal(false);
  let getById: ReturnType<typeof vi.fn>;

  async function render(row: Server): Promise<HTMLElement> {
    getById.mockReturnValue(of(row));
    fixture = TestBed.createComponent(ServerDetailComponent);
    fixture.componentRef.setInput('clusterId', 'cluster-1');
    fixture.componentRef.setInput('id', row.id);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  }

  beforeEach(async () => {
    platformAdmin.set(false);
    getById = vi.fn();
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
            getById,
            getLicenseAssignments: vi.fn().mockReturnValue(of([])),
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
        { provide: AuthService, useValue: { isPlatformAdmin: platformAdmin } },
        { provide: NzModalService, useValue: { info: vi.fn() } },
        { provide: NzMessageService, useValue: { success: vi.fn(), error: vi.fn() } },
      ],
    }).compileComponents();
  });

  const alert = (el: HTMLElement) => el.querySelector('[data-testid="licence-required-alert"]');

  it('a licensed server has no alert and an "ingesting" state', async () => {
    const el = await render(server({}));
    expect(alert(el)).toBeNull();
    expect(el.querySelector('.status-tags [data-ingest-kind]')!.getAttribute('data-ingest-kind')).toBe('ingesting');
  });

  it('a server with no licence says it is not ingesting, and explains it', async () => {
    const el = await render(server({ ingestBlockedReason: 'licenceRequired', effectiveLicenseLevel: '' }));
    expect(el.querySelector('.status-tags [data-ingest-kind]')!.getAttribute('data-ingest-kind')).toBe('licenceRequired');
    const box = alert(el)!;
    expect(box).not.toBeNull();
    const text = box.textContent ?? '';
    expect(text).toContain('servers.licenceRequired.title');
    expect(text).toContain('servers.licenceRequired.body');
    expect(text).toContain('servers.licenceRequired.trial');
  });

  it('a customer is told to ask a platform administrator; a platform admin gets the link to the licences of the server', async () => {
    const customer = await render(server({ ingestBlockedReason: 'licenceRequired' }));
    expect(customer.querySelector('[data-testid="licence-admin-link"]')).toBeNull();
    expect(alert(customer)!.textContent).toContain('servers.licenceRequired.askAdmin');
    fixture.destroy();

    platformAdmin.set(true);
    const admin = await render(server({ ingestBlockedReason: 'licenceRequired' }));
    const link = admin.querySelector('[data-testid="licence-admin-link"]')!;
    expect(link.getAttribute('href')).toBe('/admin/servers/server-2/licenses');
    expect(alert(admin)!.textContent).not.toContain('servers.licenceRequired.askAdmin');
  });

  it('a paused or ignored server gets its own state and no licence alert', async () => {
    const paused = await render(server({ platformPaused: true, ingestBlockedReason: 'platformPaused' }));
    expect(alert(paused)).toBeNull();
    expect(paused.querySelector('.status-tags [data-ingest-kind]')!.getAttribute('data-ingest-kind')).toBe('platformPaused');
    fixture.destroy();
    const ignored = await render(server({ ingestMode: 'Ignore', ingestBlockedReason: 'ignoreMode' }));
    expect(alert(ignored)).toBeNull();
    expect(ignored.querySelector('.status-tags [data-ingest-kind]')!.getAttribute('data-ingest-kind')).toBe('ignored');
  });

  it('the status line of a licence-less server never says Active', async () => {
    const el = await render(server({ ingestBlockedReason: 'licenceRequired' }));
    expect(el.querySelector('.status-tags')!.textContent).not.toContain('Active');
  });
});
