import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { HttpErrorResponse, provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { of, throwError } from 'rxjs';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import {
  INTEGRITY_READ_ROLE_CODE,
  IntegrityComponent,
  isIntegrityRoleRefusal,
} from './integrity.component';
import { ClusterService } from '../../core/api/cluster.service';
import { ServerService } from '../../core/api/server.service';
import { NzModalService } from 'ng-zorro-antd/modal';
import { Server } from '../../core/models/server.model';

// VEZHA-216: the watch list is a read route that needs the Manager role. The page asks for it on
// open for every member of a Total-licence server, so a Viewer gets the backend's 403, whose body
// is `{ error, code }` (not `{ message }`). It must show a clear "role required" state.

const ROLE_TEXT =
  'Manager, Admin or Owner role required to read integrity watches, snapshots, diffs and forensic reports on a server';

function roleRefusal(): HttpErrorResponse {
  return new HttpErrorResponse({
    status: 403,
    statusText: 'Forbidden',
    url: '/api/clusters/c1/servers/s1/integrity/watches',
    error: { error: ROLE_TEXT, code: '0x000B000D' },
  });
}

describe('IntegrityComponent: the role refusal of the read routes', () => {
  let fixture: ComponentFixture<IntegrityComponent>;
  let serverService: { getById: ReturnType<typeof vi.fn>; listIntegrityWatches: ReturnType<typeof vi.fn> };

  const server = {
    id: 's1',
    clusterId: 'c1',
    name: 'web-01',
    hostname: 'web-01.example.test',
    alias: null,
    effectiveLicenseLevel: 'Total',
  } as Server;

  async function open(): Promise<HTMLElement> {
    fixture = TestBed.createComponent(IntegrityComponent);
    fixture.componentRef.setInput('clusterId', 'c1');
    fixture.componentRef.setInput('serverId', 's1');
    fixture.detectChanges();
    await vi.waitFor(() => expect(fixture.componentInstance.loading()).toBe(false));
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  }

  beforeEach(async () => {
    serverService = {
      getById: vi.fn().mockReturnValue(of(server)),
      listIntegrityWatches: vi.fn(),
    };
    await TestBed.configureTestingModule({
      imports: [IntegrityComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: ServerService, useValue: serverService },
        {
          provide: ClusterService,
          useValue: {
            getMyRole: vi.fn().mockReturnValue(of({ role: 'Manager', isPlatformAdmin: false })),
          },
        },
        { provide: NzModalService, useValue: { confirm: vi.fn(), create: vi.fn() } },
      ],
    }).compileComponents();
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', {
      integrity: {
        roleRequired: 'Manager role required',
        roleHint: 'ask a Manager',
        licenseRequired: 'Total license required',
      },
    });
    translate.use('en');
  });

  it('shows a Manager-role-required state for the 403 of a Viewer, not [object Object]', async () => {
    serverService.listIntegrityWatches.mockReturnValue(throwError(() => roleRefusal()));
    const page = await open();

    expect(fixture.componentInstance.roleError()).toBe(true);
    expect(fixture.componentInstance.errorMessage()).toBe('');
    const card = page.querySelector('[data-testid="integrity-role-required"]');
    expect(card).not.toBeNull();
    expect(card?.textContent).toContain('Manager role required');
    expect(page.textContent).not.toContain('[object Object]');
    // nothing of the watch page itself: no header with the add button, no error line
    expect(page.querySelector('.page-head')).toBeNull();
    expect(page.querySelector('.error-message')).toBeNull();
    expect(serverService.listIntegrityWatches).toHaveBeenCalledTimes(1);
  });

  it('shows the backend text of any other error, read from { error, code }', async () => {
    serverService.listIntegrityWatches.mockReturnValue(
      throwError(
        () =>
          new HttpErrorResponse({
            status: 500,
            statusText: 'Internal Server Error',
            error: { error: 'agent command failed', code: '0x000D0033' },
          }),
      ),
    );
    const page = await open();

    expect(fixture.componentInstance.roleError()).toBe(false);
    expect(fixture.componentInstance.errorMessage()).toBe('agent command failed');
    expect(page.querySelector('.error-message')?.textContent).toContain('agent command failed');
    expect(page.querySelector('[data-testid="integrity-role-required"]')).toBeNull();
    expect(page.textContent).not.toContain('[object Object]');
  });

  it('does not treat a 403 with another code as the role refusal', async () => {
    serverService.listIntegrityWatches.mockReturnValue(
      throwError(
        () =>
          new HttpErrorResponse({
            status: 403,
            error: { error: 'No access to this server', code: '0x00030022' },
          }),
      ),
    );
    const page = await open();

    expect(fixture.componentInstance.roleError()).toBe(false);
    expect(fixture.componentInstance.errorMessage()).toBe('No access to this server');
    expect(page.querySelector('[data-testid="integrity-role-required"]')).toBeNull();
  });

  it('shows a readable line, never [object Object], when the error has no body', async () => {
    serverService.listIntegrityWatches.mockReturnValue(
      throwError(() => new HttpErrorResponse({ status: 0, statusText: 'Unknown Error' })),
    );
    const page = await open();

    expect(fixture.componentInstance.errorMessage()).toContain('Http failure response');
    expect(page.textContent).not.toContain('[object Object]');
  });

  it('lists the watches for a caller the backend lets in', async () => {
    serverService.listIntegrityWatches.mockReturnValue(
      of({
        watches: [
          {
            id: 'w1',
            name: 'site',
            path: '/var/www',
            includes: [],
            excludes: [],
            fileCount: 3,
            sizeBytes: 10,
          },
        ],
      }),
    );
    const page = await open();

    expect(fixture.componentInstance.roleError()).toBe(false);
    expect(fixture.componentInstance.errorMessage()).toBe('');
    expect(fixture.componentInstance.watches().length).toBe(1);
    expect(page.querySelector('.page-head')).not.toBeNull();
    expect(page.querySelector('[data-testid="integrity-role-required"]')).toBeNull();
  });

  it('recognises only the 403 with the code of the read gate', () => {
    expect(INTEGRITY_READ_ROLE_CODE).toBe('0x000B000D'); // the code of the backend gate
    expect(isIntegrityRoleRefusal(roleRefusal())).toBe(true);
    const other = (status: number, error: unknown) =>
      isIntegrityRoleRefusal(new HttpErrorResponse({ status, error }));
    expect(other(403, { error: 'x', code: '0x000B000B' })).toBe(false); // the write gate
    expect(other(403, { error: 'x', code: '0x00030022' })).toBe(false);
    expect(other(401, { error: 'x', code: '0x000B000D' })).toBe(false);
    expect(other(403, null)).toBe(false);
    expect(other(403, 'Forbidden')).toBe(false);
    expect(other(403, { message: 'x' })).toBe(false);
    expect(isIntegrityRoleRefusal(new Error('boom'))).toBe(false);
    expect(isIntegrityRoleRefusal(undefined)).toBe(false);
  });
});
