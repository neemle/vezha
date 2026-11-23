import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { HttpErrorResponse, provideHttpClient } from '@angular/common/http';
import { NEVER, of, throwError } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalModule, NzModalService } from 'ng-zorro-antd/modal';
import { TranslateModule } from '@ngx-translate/core';
import { ProcessEntry, ProcessListComponent } from './process-list.component';
import { ServerService } from '../../core/api/server.service';
import { ProcessFavoriteService } from '../../core/api/process-favorite.service';
import { ClusterService } from '../../core/api/cluster.service';
import { ProcessFavorite } from '../../core/models/alert-rule.model';
import { Server } from '../../core/models/server.model';

// VEZHA-215: the live-telemetry stream sends a caller below Admin the executable path in place of
// the command line, and favourites are stored in the cluster and read by every member, so a
// favourite is never made from the command line.
describe('ProcessListComponent favourites (VEZHA-215)', () => {
  const SECRET = 'S3CR3T-CMDLINE-VALUE';

  const entry = (over: Partial<ProcessEntry>): ProcessEntry => ({
    pid: 4242,
    ppid: 1,
    name: 'backup',
    exe: '/usr/local/bin/backup',
    cmdline: `/usr/local/bin/backup --password=${SECRET}`,
    status: 'Sleeping',
    user: 'root',
    cpuPct: 0,
    rssMib: 1,
    virtMib: 1,
    readBytesPerSec: 0,
    writeBytesPerSec: 0,
    startTime: 0,
    ...over,
  });

  let component: ProcessListComponent;
  let favServiceSpy: Record<string, ReturnType<typeof vi.fn>>;
  let modalSpy: { confirm: ReturnType<typeof vi.fn> };

  beforeEach(async () => {
    favServiceSpy = {
      getByCluster: vi.fn().mockReturnValue(of([])),
      create: vi.fn().mockReturnValue(of({})),
      delete: vi.fn(),
    };
    modalSpy = { confirm: vi.fn() };

    // the page imports NzModalModule, which provides its own NzModalService to the component:
    // take it out so that the spy below is the one the page asks (the template has no modal)
    TestBed.overrideComponent(ProcessListComponent, { remove: { imports: [NzModalModule] } });
    await TestBed.configureTestingModule({
      imports: [ProcessListComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        { provide: ServerService, useValue: { getById: vi.fn() } },
        { provide: ProcessFavoriteService, useValue: favServiceSpy },
        { provide: NzMessageService, useValue: { success: vi.fn(), error: vi.fn(), warning: vi.fn() } },
        { provide: NzModalService, useValue: modalSpy },
      ],
    }).compileComponents();

    const fixture = TestBed.createComponent(ProcessListComponent);
    fixture.componentRef.setInput('clusterId', 'cluster-1');
    fixture.componentRef.setInput('serverId', 'server-1');
    component = fixture.componentInstance;
    component.server.set({ id: 'server-1', clusterId: 'cluster-1' } as Server);
  });

  /** Adds a favourite from `proc` the way the page does and returns what it sent and showed. */
  const addFavorite = (proc: ProcessEntry): { sent: { cmdlinePattern: string }; shown: string } => {
    component.onAddFavorite(proc);
    expect(modalSpy.confirm).toHaveBeenCalledTimes(1);
    const options = modalSpy.confirm.mock.calls[0][0] as { nzContent: string; nzOnOk: () => void };
    options.nzOnOk();
    expect(favServiceSpy['create']).toHaveBeenCalledTimes(1);
    const [clusterId, dto] = favServiceSpy['create'].mock.calls[0];
    expect(clusterId).toBe('cluster-1');
    return { sent: dto, shown: options.nzContent };
  };

  it('stores the executable, never the command line, as the pattern of a favourite', () => {
    const { sent, shown } = addFavorite(entry({}));
    expect(sent.cmdlinePattern).toBe('/usr/local/bin/backup');
    expect(JSON.stringify(sent)).not.toContain(SECRET);
    expect(shown).not.toContain(SECRET);
  });

  it('falls back to the process name when the process has no executable', () => {
    const { sent } = addFavorite(entry({ exe: '', name: 'kworker/0:1', cmdline: 'kworker/0:1' }));
    expect(sent.cmdlinePattern).toBe('kworker/0:1');
  });

  it('shows the star of a favourite to a caller whose command line is redacted to the executable', () => {
    const favorite = {
      id: 'f1',
      cmdlinePattern: '/usr/local/bin/backup',
      displayName: 'backup',
    } as ProcessFavorite;
    component.favorites.set([favorite]);
    const redacted = entry({ cmdline: '/usr/local/bin/backup' });
    const full = entry({});
    expect(component.getFavoriteForProcess(redacted)).toBe(favorite);
    expect(component.getFavoriteForProcess(full)).toBe(favorite);
    expect(component.getFavoriteForProcess(entry({ exe: '/bin/other', cmdline: '/bin/other' }))).toBeNull();
  });

  it('keeps searching a redacted process by name, executable and user', () => {
    const redacted = entry({ cmdline: '/usr/local/bin/backup' });
    component.processes.set([redacted, entry({ pid: 1, name: 'init', exe: '/sbin/init', cmdline: '/sbin/init' })]);
    for (const term of ['backup', '/usr/local/bin', 'root']) {
      component.searchTermValue = term;
      component.onSearchChange();
      expect(component.filteredProcesses().some((p) => p.pid === 4242)).toBe(true);
    }
    component.searchTermValue = 'password';
    component.onSearchChange();
    expect(component.filteredProcesses()).toEqual([]);
  });
});

// VEZHA-105: creating a process favourite needs the cluster role Manager or higher (the backend
// answers a Viewer 403), so the page offers "Add favorite" only where it can succeed, and the
// 403 is a role message, never a licence one.
describe('ProcessListComponent add favourite by role (VEZHA-105)', () => {
  let component: ProcessListComponent;
  let clusterSpy: { getMyRole: ReturnType<typeof vi.fn> };
  let favServiceSpy: Record<string, ReturnType<typeof vi.fn>>;
  let modalSpy: { confirm: ReturnType<typeof vi.fn> };
  let messageSpy: Record<string, ReturnType<typeof vi.fn>>;

  const loadRole = (): void => {
    (component as unknown as { loadMyRole: () => void }).loadMyRole();
  };

  beforeEach(async () => {
    clusterSpy = { getMyRole: vi.fn() };
    favServiceSpy = {
      getByCluster: vi.fn().mockReturnValue(of([])),
      create: vi.fn(),
      delete: vi.fn(),
    };
    modalSpy = { confirm: vi.fn() };
    messageSpy = { success: vi.fn(), error: vi.fn(), warning: vi.fn() };

    TestBed.overrideComponent(ProcessListComponent, { remove: { imports: [NzModalModule] } });
    await TestBed.configureTestingModule({
      imports: [ProcessListComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        { provide: ServerService, useValue: { getById: vi.fn() } },
        { provide: ProcessFavoriteService, useValue: favServiceSpy },
        { provide: ClusterService, useValue: clusterSpy },
        { provide: NzMessageService, useValue: messageSpy },
        { provide: NzModalService, useValue: modalSpy },
      ],
    }).compileComponents();

    const fixture = TestBed.createComponent(ProcessListComponent);
    fixture.componentRef.setInput('clusterId', 'cluster-1');
    fixture.componentRef.setInput('serverId', 'server-1');
    component = fixture.componentInstance;
    component.server.set({ id: 'server-1', clusterId: 'cluster-1' } as Server);
  });

  it('offers Add favorite to Manager, Admin and Owner, and not while the role is not known', () => {
    expect(component.canAddFavorite()).toBe(false);
    for (const role of ['Manager', 'Admin', 'Owner']) {
      clusterSpy.getMyRole.mockReturnValue(of({ role, isPlatformAdmin: false }));
      loadRole();
      expect(clusterSpy.getMyRole).toHaveBeenLastCalledWith('cluster-1');
      expect(component.canAddFavorite(), role).toBe(true);
    }
  });

  it('does not offer Add favorite to a Viewer', () => {
    clusterSpy.getMyRole.mockReturnValue(of({ role: 'Viewer', isPlatformAdmin: false }));
    loadRole();
    expect(component.canAddFavorite()).toBe(false);
  });

  it('offers it to a platform admin even when the member role is Viewer or absent', () => {
    clusterSpy.getMyRole.mockReturnValue(of({ role: 'Viewer', isPlatformAdmin: true }));
    loadRole();
    expect(component.canAddFavorite()).toBe(true);
    clusterSpy.getMyRole.mockReturnValue(of({ role: null, isPlatformAdmin: true }));
    loadRole();
    expect(component.canAddFavorite()).toBe(true);
  });

  it('leaves a caller without a role (a legacy access-grant holder) and a failed lookup to the server', () => {
    clusterSpy.getMyRole.mockReturnValue(of({ role: null, isPlatformAdmin: false }));
    loadRole();
    expect(component.canAddFavorite()).toBe(true);
    component.myRole.set(undefined);
    expect(component.canAddFavorite()).toBe(false);
    clusterSpy.getMyRole.mockReturnValue(throwError(() => new HttpErrorResponse({ status: 403 })));
    loadRole();
    expect(component.canAddFavorite()).toBe(true);
  });

  for (const tree of [false, true]) {
  it(`renders the Add favorite button for a Manager and not for a Viewer (tree view: ${tree})`, () => {
    const fixture = TestBed.createComponent(ProcessListComponent);
    fixture.componentRef.setInput('clusterId', 'cluster-1');
    fixture.componentRef.setInput('serverId', 'server-1');
    const page = fixture.componentInstance;
    page.treeViewValue = tree;
    // ngOnInit asks for the server and never gets an answer: the page is set up by hand below
    (TestBed.inject(ServerService) as unknown as { getById: ReturnType<typeof vi.fn> }).getById.mockReturnValue(NEVER);
    clusterSpy.getMyRole.mockReturnValue(NEVER);
    fixture.detectChanges();
    page.loading.set(false);
    page.server.set({ id: 'server-1', clusterId: 'cluster-1' } as Server);
    page.processes.set([
      {
        pid: 7,
        ppid: 1,
        name: 'redis',
        exe: '/usr/bin/redis',
        cmdline: '/usr/bin/redis',
        status: 'Sleeping',
        user: 'root',
        cpuPct: 0,
        rssMib: 1,
        virtMib: 1,
        readBytesPerSec: 0,
        writeBytesPerSec: 0,
        startTime: 0,
      },
    ]);
    page.expandedPid.set(7);
    const addButtons = (): number =>
      fixture.nativeElement.querySelectorAll('.detail-actions button').length;
    page.myRole.set('Manager');
    fixture.detectChanges();
    expect(addButtons(), 'Manager').toBe(1);
    page.myRole.set('Viewer');
    fixture.detectChanges();
    expect(addButtons(), 'Viewer').toBe(0);
    page.isPlatformAdmin.set(true);
    fixture.detectChanges();
    expect(addButtons(), 'platform admin').toBe(1);
  });
  }

  it('answers a 403 of the create with the role message, not the licence one', () => {
    favServiceSpy['create'].mockReturnValue(
      throwError(() => new HttpErrorResponse({ status: 403 })),
    );
    component.onAddFavorite({ pid: 1, name: 'redis', exe: '/usr/bin/redis' } as ProcessEntry);
    const options = modalSpy.confirm.mock.calls[0][0] as { nzOnOk: () => void };
    options.nzOnOk();
    expect(messageSpy['error']).toHaveBeenCalledTimes(1);
    const text = String(messageSpy['error'].mock.calls[0][0]);
    expect(text).toContain('Manager');
    expect(text).not.toContain('License');
  });
});
