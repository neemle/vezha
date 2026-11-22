import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { of } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalModule, NzModalService } from 'ng-zorro-antd/modal';
import { TranslateModule } from '@ngx-translate/core';
import { ProcessEntry, ProcessListComponent } from './process-list.component';
import { ServerService } from '../../core/api/server.service';
import { ProcessFavoriteService } from '../../core/api/process-favorite.service';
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
