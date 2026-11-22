import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { HttpErrorResponse, provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { NEVER, Observable, of, throwError } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { NzModalService } from 'ng-zorro-antd/modal';
import { NzMessageService } from 'ng-zorro-antd/message';
import { IntegrityComponent } from './integrity.component';
import { ClusterService } from '../../core/api/cluster.service';
import { ServerService } from '../../core/api/server.service';
import { Server } from '../../core/models/server.model';
import {
  SERVER_ADMIN_ROLES,
  SERVER_MANAGER_ROLES,
  roleAllows,
} from '../../core/utils/server-roles';

// VEZHA-211: the write controls of the integrity page follow the backend gates exactly.
//   Owner, Admin, Manager (verify_server_forensics_write_access, 0x000B000B): create a watch,
//     snapshot now, start a diff.
//   Owner, Admin (verify_server_integrity_admin_access, 0x000B000E): update, delete, reset the
//     baseline (they can blind the monitoring). A platform admin passes both.
// While the role loads, or when it cannot be read, nothing is offered (fail closed).

const ADMIN_TEXT =
  'Admin or Owner role required to change or delete integrity watches or reset the baseline';

type MyRole = { role: string | null; isPlatformAdmin: boolean };

const WATCH = {
  id: 'w1',
  name: 'site',
  path: '/var/www',
  createdAt: '2026-01-01T00:00:00Z',
  includes: ['**'],
  excludes: [],
  fileCount: 3,
  sizeBytes: 10,
};

const SNAPSHOTS = {
  snapshots: [
    { timestamp: 'baseline', isBaseline: true, fileCount: 3, sizeBytes: 10 },
    { timestamp: '20260422T040000Z', isBaseline: false, fileCount: 3, sizeBytes: 10 },
  ],
};

const CONTROLS = {
  add: '[data-testid="integrity-add-watch"]',
  edit: '[data-testid="integrity-edit-watch"]',
  reset: '[data-testid="integrity-reset-baseline"]',
  remove: '[data-testid="integrity-delete-watch"]',
  snapshot: '[data-testid="integrity-snapshot-now"]',
  diff: '[data-testid="integrity-generate-diff"]',
};

type Visible = Record<keyof typeof CONTROLS, boolean>;
const ALL: Visible = { add: true, edit: true, reset: true, remove: true, snapshot: true, diff: true };
const NONE: Visible = { add: false, edit: false, reset: false, remove: false, snapshot: false, diff: false };
const MANAGER: Visible = { ...NONE, add: true, snapshot: true, diff: true };

// Every case mounts the whole page (ng-zorro cards, tooltips, collapse): ~0.1-0.4 s warm, but the
// FIRST mount in a worker pays the lazy-load and JIT cost, 3-10x a warm one, and under CPU load
// (cargo beside containers, load average 20+) that crossed the 5 s default. So (1) the first
// mount is done once in beforeAll, outside the budget of any assertion, and (2) the cases get a
// ceiling that a loaded host cannot reach. Neither changes what is asserted. A hung case still
// fails, at 20 s.
const CASE_TIMEOUT_MS = 20_000;
const WARM_UP_TIMEOUT_MS = 60_000;
const WAIT = { timeout: 15_000, interval: 10 };

describe('IntegrityComponent: write controls per role (VEZHA-211)', { timeout: CASE_TIMEOUT_MS }, () => {
  let fixture: ComponentFixture<IntegrityComponent>;
  let serverService: Record<string, ReturnType<typeof vi.fn>>;
  let modal: { confirm: ReturnType<typeof vi.fn>; create: ReturnType<typeof vi.fn> };
  let message: Record<string, ReturnType<typeof vi.fn>>;

  const server = {
    id: 's1',
    clusterId: 'c1',
    name: 'web-01',
    hostname: 'web-01.example.test',
    alias: null,
    effectiveLicenseLevel: 'Total',
  } as Server;

  async function open(role: Observable<MyRole>): Promise<HTMLElement> {
    await TestBed.configureTestingModule({
      imports: [IntegrityComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: ServerService, useValue: serverService },
        { provide: ClusterService, useValue: { getMyRole: vi.fn().mockReturnValue(role) } },
        { provide: NzModalService, useValue: modal },
        { provide: NzMessageService, useValue: message },
      ],
    }).compileComponents();
    fixture = TestBed.createComponent(IntegrityComponent);
    fixture.componentRef.setInput('clusterId', 'c1');
    fixture.componentRef.setInput('serverId', 's1');
    fixture.detectChanges();
    await vi.waitFor(() => expect(fixture.componentInstance.loading()).toBe(false), WAIT);
    // open the watch (its snapshots load), so every per-watch control is on the page
    fixture.componentInstance.toggle(fixture.componentInstance.watches()[0]);
    await vi.waitFor(
      () => expect(fixture.componentInstance.uiFor('w1')?.snapshots.length).toBe(2),
      WAIT,
    );
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  }

  function visible(page: HTMLElement): Visible {
    const out = {} as Visible;
    for (const key of Object.keys(CONTROLS) as (keyof typeof CONTROLS)[]) {
      out[key] = page.querySelector(CONTROLS[key]) !== null;
    }
    return out;
  }

  beforeAll(async () => {
    resetMocks();
    await open(of({ role: 'Owner', isPlatformAdmin: false }));
    fixture.destroy();
    TestBed.resetTestingModule();
  }, WARM_UP_TIMEOUT_MS);

  beforeEach(resetMocks);

  function resetMocks(): void {
    serverService = {
      getById: vi.fn().mockReturnValue(of(server)),
      listIntegrityWatches: vi.fn().mockReturnValue(of({ watches: [WATCH] })),
      listIntegritySnapshots: vi.fn().mockReturnValue(of(SNAPSHOTS)),
      deleteIntegrityWatch: vi.fn(),
      resetIntegrityBaseline: vi.fn(),
    };
    modal = { confirm: vi.fn(), create: vi.fn() };
    message = {
      error: vi.fn(),
      success: vi.fn(),
      info: vi.fn(),
      warning: vi.fn(),
    };
  }

  const CASES: { name: string; role: MyRole; expected: Visible }[] = [
    { name: 'an Owner', role: { role: 'Owner', isPlatformAdmin: false }, expected: ALL },
    { name: 'an Admin', role: { role: 'Admin', isPlatformAdmin: false }, expected: ALL },
    { name: 'a Manager', role: { role: 'Manager', isPlatformAdmin: false }, expected: MANAGER },
    { name: 'a Viewer', role: { role: 'Viewer', isPlatformAdmin: false }, expected: NONE },
    { name: 'a platform admin who is no member', role: { role: null, isPlatformAdmin: true }, expected: ALL },
    { name: 'a platform admin who is a Viewer', role: { role: 'Viewer', isPlatformAdmin: true }, expected: ALL },
    { name: 'a role the backend does not know', role: { role: 'Superuser', isPlatformAdmin: false }, expected: NONE },
    { name: 'a role spelled in lower case', role: { role: 'manager', isPlatformAdmin: false }, expected: NONE },
    { name: 'no role at all', role: { role: null, isPlatformAdmin: false }, expected: NONE },
  ];

  for (const c of CASES) {
    it(`offers ${c.name} exactly the actions the backend gates allow`, async () => {
      const page = await open(of(c.role));
      expect(visible(page)).toEqual(c.expected);
    });
  }

  it('offers nothing while the role is still loading', async () => {
    const page = await open(NEVER);
    expect(visible(page)).toEqual(NONE);
    // the page itself is there (the watch list is read, not gated by the role lookup)
    expect(page.querySelector('.watch-card')).not.toBeNull();
  });

  it('offers nothing when the role cannot be read', async () => {
    const page = await open(
      throwError(() => new HttpErrorResponse({ status: 500, error: { error: 'down' } })),
    );
    expect(visible(page)).toEqual(NONE);
  });

  it('shows the 403 text of the server when a delete or a reset is refused anyway', async () => {
    // an Admin whose role was lowered since the page opened: the backend still decides
    const refusal = new HttpErrorResponse({
      status: 403,
      statusText: 'Forbidden',
      error: { error: ADMIN_TEXT, code: '0x000B000E' },
    });
    serverService['deleteIntegrityWatch'].mockReturnValue(throwError(() => refusal));
    serverService['resetIntegrityBaseline'].mockReturnValue(throwError(() => refusal));
    await open(of({ role: 'Admin', isPlatformAdmin: false }));
    const component = fixture.componentInstance;

    component.confirmDeleteWatch(WATCH);
    const onDelete = modal.confirm.mock.calls[0][0].nzOnOk as () => Promise<void>;
    await onDelete();
    expect(message['error']).toHaveBeenLastCalledWith(ADMIN_TEXT);

    component.confirmResetBaseline(WATCH);
    const onReset = modal.confirm.mock.calls[1][0].nzOnOk as () => Promise<void>;
    await onReset();
    expect(message['error']).toHaveBeenLastCalledWith(ADMIN_TEXT);
    expect(message['error']).not.toHaveBeenCalledWith(expect.stringContaining('[object Object]'));
  });
});

describe('the role lists of the integrity and forensic write gates', () => {
  it('mirror the backend: Manager and up for create, snapshot, diff, forensic; Admin and up for update, delete, reset', () => {
    expect([...SERVER_MANAGER_ROLES]).toEqual(['Owner', 'Admin', 'Manager']);
    expect([...SERVER_ADMIN_ROLES]).toEqual(['Owner', 'Admin']);
    const me = (role: string | null, isPlatformAdmin = false) => ({ role, isPlatformAdmin });
    expect(roleAllows(me('Manager'), SERVER_ADMIN_ROLES)).toBe(false);
    expect(roleAllows(me('Manager'), SERVER_MANAGER_ROLES)).toBe(true);
    expect(roleAllows(me('Viewer'), SERVER_MANAGER_ROLES)).toBe(false);
    expect(roleAllows(me(null, true), SERVER_ADMIN_ROLES)).toBe(true);
    expect(roleAllows(null, SERVER_MANAGER_ROLES)).toBe(false);
  });
});
