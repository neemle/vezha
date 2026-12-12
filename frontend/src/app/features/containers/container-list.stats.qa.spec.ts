import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { TranslateLoader, TranslateModule, TranslateService } from '@ngx-translate/core';
import { of } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { ContainerListComponent } from './container-list.component';
import { ContainerInfo } from '../../core/models/container.model';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import en from '../../../../public/assets/i18n/en.json';
import uk from '../../../../public/assets/i18n/uk.json';

/**
 * QA of VEZHA-208 E-CONT-3 F16 (run8-agent-econt3-qa): the dev's specs leave the translation key as a key. These render the
 * dash cells with the REAL English file and with the Ukrainian one (E-CONT-4 F-8 added `containers.noStats` to it; the
 * other 58 languages fall back to English), and read the accessible name the way a screen reader does: the `aria-label` of
 * a table cell, which is a cell role (an `aria-label` on a plain `span` would be ignored).
 */
const CASE_TIMEOUT_MS = 20_000;
const WARM_UP_TIMEOUT_MS = 60_000;

describe('ContainerListComponent dash cells, QA of F16', { timeout: CASE_TIMEOUT_MS }, () => {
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

  const files: Record<string, unknown> = { en, uk };

  async function show(containers: ContainerInfo[], lang: string) {
    FakeEventSource.instances = [];
    vi.stubGlobal('EventSource', FakeEventSource);
    await TestBed.configureTestingModule({
      imports: [
        ContainerListComponent,
        TranslateModule.forRoot({
          loader: { provide: TranslateLoader, useValue: { getTranslation: (l: string) => of(files[l] ?? {}) } },
          fallbackLang: 'en',
        }),
      ],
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
    const translate = TestBed.inject(TranslateService);
    translate.setFallbackLang('en');
    await new Promise<void>((resolve) => translate.use(lang).subscribe(() => resolve()));
    fixture = TestBed.createComponent(ContainerListComponent);
    fixture.componentRef.setInput('clusterId', 'c1');
    fixture.componentRef.setInput('serverId', 's1');
    fixture.detectChanges();
    FakeEventSource.instances[0].onmessage?.({ data: JSON.stringify({ containers }) });
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
  }

  function rowCells(id: string): HTMLElement[] {
    const rows = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('tbody tr'));
    const row = rows.find((r) => (r.textContent ?? '').includes(`name-${id}`));
    expect(row, `the row of ${id}`).toBeTruthy();
    return Array.from(row!.querySelectorAll('td')) as HTMLElement[];
  }

  beforeAll(async () => {
    await show([container('warm', 'running')], 'en');
    fixture.destroy();
    TestBed.resetTestingModule();
    vi.unstubAllGlobals();
  }, WARM_UP_TIMEOUT_MS);

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('names both dash cells with the English text of the real file', async () => {
    await show([container('r1', 'running')], 'en');
    const [cpu, memory] = [rowCells('r1')[4], rowCells('r1')[5]];
    for (const cell of [cpu, memory]) {
      expect(cell.tagName).toBe('TD');
      expect(cell.getAttribute('aria-label')).toBe('No statistics available');
      expect(cell.getAttribute('title')).toBe('No statistics available');
      expect(cell.hasAttribute('role')).toBe(false);
    }
  });

  // E-CONT-4 F-8: uk.json now has containers.noStats, so the Ukrainian page no longer falls back to English for the
  // dash (this spec said "falls back to English (uk.json has no containers.noStats)": the 701.1 change of the QA spec)
  it('names the dash cells in Ukrainian on the Ukrainian page and never shows the key', async () => {
    expect((uk as { containers: Record<string, string> }).containers['noStats']).toBe('Статистика недоступна');
    await show([container('r2', 'running')], 'uk');
    const cell = rowCells('r2')[4];
    expect(cell.getAttribute('aria-label')).toBe('Статистика недоступна');
    expect(cell.getAttribute('title')).toBe('Статистика недоступна');
    expect(cell.getAttribute('aria-label')).not.toBe('containers.noStats');
    // the neighbouring header of the same file does come out in Ukrainian: the page IS in uk
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('Пам\'ять');
  });

  it('every dash cell has a name, no numeric cell has one, over a mixed table of every state', async () => {
    await show(
      [
        container('a', 'running'),
        container('b', 'running', { cpuPct: 3, memoryMib: 10, memoryLimitMib: 100 }),
        container('c', 'paused'),
        container('d', 'exited'),
        container('e', 'restarting'),
        container('f', 'running', { memoryLimitMib: 512 }),
      ],
      'en',
    );
    const named = (id: string) => [rowCells(id)[4], rowCells(id)[5]].map((c) => c.getAttribute('aria-label'));
    expect(named('a')).toEqual(['No statistics available', 'No statistics available']);
    for (const id of ['b', 'c', 'd', 'e', 'f']) {
      expect(named(id), id).toEqual([null, null]);
    }
    const labelled = (fixture.nativeElement as HTMLElement).querySelectorAll('td[aria-label]');
    expect(labelled.length).toBe(2);
    // the label sits on cells only: nothing else on the page carries it
    expect((fixture.nativeElement as HTMLElement).querySelectorAll('[aria-label="No statistics available"]').length).toBe(2);
  });

  it('the label follows the data: a container that gets its stats loses the label at the next message', async () => {
    await show([container('g', 'running')], 'en');
    expect(rowCells('g')[4].getAttribute('aria-label')).toBe('No statistics available');
    FakeEventSource.instances[0].onmessage?.({
      data: JSON.stringify({ containers: [container('g', 'running', { cpuPct: 1, memoryMib: 2, memoryLimitMib: 4 })] }),
    });
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
    expect(rowCells('g')[4].hasAttribute('aria-label')).toBe(false);
    expect(rowCells('g')[4].hasAttribute('title')).toBe(false);
  });
});
