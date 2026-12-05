import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { TranslateModule } from '@ngx-translate/core';
import { of } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { ContainerListComponent } from './container-list.component';
import { ContainerInfo } from '../../core/models/container.model';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import en from '../../../../public/assets/i18n/en.json';

/**
 * VEZHA-208 E-CONT-2: a running container the agent has no stats for goes out with zeros (the wire
 * has no "no value" for a number). The table must not show that as "0.0%" and "0 MiB": it draws a
 * dash in the CPU and the memory cell. A running container with stats, and a container that is not
 * running, keep their numbers.
 */
// the first mount of the whole table in a worker pays the lazy-load and JIT cost, 3 to 10 times a warm
// one: done once in beforeAll, outside the budget of any assertion (as the role spec of this folder does)
const CASE_TIMEOUT_MS = 20_000;
const WARM_UP_TIMEOUT_MS = 60_000;

describe('ContainerListComponent containers without stats (VEZHA-208 E-CONT-2)', { timeout: CASE_TIMEOUT_MS }, () => {
  class FakeEventSource {
    static instances: FakeEventSource[] = [];
    static readonly CLOSED = 2;
    readyState = 0;
    onopen: (() => void) | null = null;
    onmessage: ((ev: unknown) => void) | null = null;
    onerror: (() => void) | null = null;
    constructor(public url: string, public init?: unknown) { FakeEventSource.instances.push(this); }
    close() { this.readyState = FakeEventSource.CLOSED; }
  }

  const container = (id: string, state: string, stats: Partial<ContainerInfo> = {}): ContainerInfo => ({
    containerId: id, name: `name-${id}`, image: 'repo/img:1', state, status: state, created: 0,
    stackName: '', serviceName: '', ports: [], cpuPct: 0, memoryMib: 0, memoryLimitMib: 0,
    healthStatus: '', readKibS: 0, writeKibS: 0, ...stats,
  });

  let fixture: ComponentFixture<ContainerListComponent>;

  async function show(containers: ContainerInfo[]) {
    FakeEventSource.instances = [];
    vi.stubGlobal('EventSource', FakeEventSource);
    await TestBed.configureTestingModule({
      imports: [ContainerListComponent, TranslateModule.forRoot()],
      providers: [
        provideRouter([]),
        { provide: NzModalService, useValue: { confirm: vi.fn() } },
        { provide: NzMessageService, useValue: { success: vi.fn(), error: vi.fn() } },
        {
          provide: ServerService,
          useValue: { getById: vi.fn().mockReturnValue(of({ id: 's1', clusterId: 'c1', name: 'srv', hostname: 'h', alias: null })) },
        },
        { provide: ClusterService, useValue: { getMyRole: vi.fn().mockReturnValue(of({ role: 'Viewer', isPlatformAdmin: false })) } },
      ],
    }).compileComponents();
    fixture = TestBed.createComponent(ContainerListComponent);
    fixture.componentRef.setInput('clusterId', 'c1');
    fixture.componentRef.setInput('serverId', 's1');
    fixture.detectChanges();
    FakeEventSource.instances[0].onmessage?.({ data: JSON.stringify({ containers }) });
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
  }

  /** The text of the CPU and the memory cell of the row of a container (the label key of the unit stays a key). */
  function cells(id: string): { cpu: string; memory: string } {
    const rows = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('tbody tr'));
    const row = rows.find((r) => (r.textContent ?? '').includes(`name-${id}`));
    expect(row, `the row of ${id}`).toBeTruthy();
    const tds = Array.from(row!.querySelectorAll('td')).map((td) => (td.textContent ?? '').replace(/\s+/g, ' ').trim());
    return { cpu: tds[4], memory: tds[5] };
  }

  const DASH = '–';

  beforeAll(async () => {
    await show([container('warm', 'running')]);
    fixture.destroy();
    TestBed.resetTestingModule();
    vi.unstubAllGlobals();
  }, WARM_UP_TIMEOUT_MS);

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('draws a dash for a running container with no stats, in both cells', async () => {
    await show([container('run1', 'running')]);
    expect(cells('run1')).toEqual({ cpu: DASH, memory: DASH });
  });

  it('keeps the numbers of a running container that has stats', async () => {
    await show([container('run2', 'running', { cpuPct: 12.34, memoryMib: 64, memoryLimitMib: 1024 })]);
    const c = cells('run2');
    expect(c.cpu).toBe('12.3%');
    expect(c.memory).toContain('64 / 1,024');
  });

  it('a running container with a memory figure but no limit has stats, and one with a limit but a memory of 0 too', async () => {
    await show([
      container('nolimit', 'running', { cpuPct: 1, memoryMib: 5 }),
      container('idle', 'running', { memoryLimitMib: 2048 }),
    ]);
    expect(cells('nolimit').memory).toMatch(/^5 /);
    expect(cells('nolimit').cpu).toBe('1.0%');
    expect(cells('idle').memory).toContain('0 / 2,048');
    expect(cells('idle').cpu).toBe('0.0%');
  });

  it('keeps the zeros of a container that is not running (no dash)', async () => {
    await show([container('off1', 'exited'), container('pau1', 'paused'), container('res1', 'restarting')]);
    for (const id of ['off1', 'pau1', 'res1']) {
      expect(cells(id).cpu, id).toBe('0.0%');
      expect(cells(id).memory, id).toMatch(/^0 /);
    }
  });

  it('judges each row on its own: the dash does not spread to the neighbours', async () => {
    await show([
      container('a', 'running'),
      container('b', 'running', { cpuPct: 50, memoryMib: 10, memoryLimitMib: 100 }),
      container('c', 'running'),
    ]);
    expect(cells('a').cpu).toBe(DASH);
    expect(cells('b').cpu).toBe('50.0%');
    expect(cells('c').memory).toBe(DASH);
  });

  /** The CPU and the memory cell (the elements) of the row of a container. */
  function statCells(id: string): HTMLElement[] {
    const rows = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('tbody tr'));
    const row = rows.find((r) => (r.textContent ?? '').includes(`name-${id}`));
    expect(row, `the row of ${id}`).toBeTruthy();
    const tds = Array.from(row!.querySelectorAll('td')) as HTMLElement[];
    return [tds[4], tds[5]];
  }

  // E-CONT-3 (QA finding F16): the dash is the whole content of the cell, so a screen reader read "dash" or nothing
  // and a sighted user had no word for it. Both cells now carry an accessible name and a title (the key stays a key
  // here: the spec loads no translations).
  it('gives the dash of each cell an accessible name and a title', async () => {
    await show([container('dash1', 'running')]);
    for (const cell of statCells('dash1')) {
      expect(cell.getAttribute('aria-label')).toBe('containers.noStats');
      expect(cell.getAttribute('title')).toBe('containers.noStats');
      expect((cell.textContent ?? '').trim()).toBe(DASH);
    }
  });

  it('puts no label on the cells that show numbers, nor on those of a container that is not running', async () => {
    await show([
      container('num1', 'running', { cpuPct: 5, memoryMib: 10, memoryLimitMib: 100 }),
      container('off2', 'exited'),
    ]);
    for (const id of ['num1', 'off2']) {
      for (const cell of statCells(id)) {
        expect(cell.hasAttribute('aria-label'), id).toBe(false);
        expect(cell.hasAttribute('title'), id).toBe(false);
      }
    }
  });

  it('has an English text for the label key', () => {
    expect(en.containers.noStats).toBe('No statistics available');
  });

  it('statsMissing is true only for a running container whose memory and limit are both zero', async () => {
    await show([container('x', 'running')]);
    const component = fixture.componentInstance;
    expect(component.statsMissing(container('r', 'running'))).toBe(true);
    expect(component.statsMissing(container('r', 'running', { memoryMib: 1 }))).toBe(false);
    expect(component.statsMissing(container('r', 'running', { memoryLimitMib: 1 }))).toBe(false);
    expect(component.statsMissing(container('r', 'exited'))).toBe(false);
    expect(component.statsMissing(container('r', 'paused'))).toBe(false);
  });
});
