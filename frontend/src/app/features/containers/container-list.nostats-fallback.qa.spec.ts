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
import de from '../../../../public/assets/i18n/de.json';
import fr from '../../../../public/assets/i18n/fr.json';
import ja from '../../../../public/assets/i18n/ja.json';
import ar from '../../../../public/assets/i18n/ar.json';

/**
 * QA of VEZHA-208 E-CONT-4 F-8: the dash of a container without statistics on a page whose language file has NO
 * `containers.noStats` (the 58 languages other than English and Ukrainian). The page configuration is the one of
 * `app.config.ts` (`fallbackLang: 'en'`); the files are the real ones. The accessible name (`aria-label`) and the
 * `title` of each dash cell must be the English text, never the key and never empty; the rest of the page stays in
 * the language of the file (the fallback is per key, not per file).
 */
const CASE_TIMEOUT_MS = 20_000;
const WARM_UP_TIMEOUT_MS = 60_000;
const ENGLISH = 'No statistics available';

describe('ContainerListComponent dash cells on a page without containers.noStats, QA of F-8', { timeout: CASE_TIMEOUT_MS }, () => {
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

  const container = (id: string, state: string): ContainerInfo => ({
    containerId: id, name: `name-${id}`, image: 'repo/img:1', state, status: state, created: 0,
    stackName: '', serviceName: '', ports: [], cpuPct: 0, memoryMib: 0, memoryLimitMib: 0,
    healthStatus: '', readKibS: 0, writeKibS: 0,
  });

  const files: Record<string, unknown> = { en, uk, de, fr, ja, ar };
  let fixture: ComponentFixture<ContainerListComponent>;

  async function show(lang: string) {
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
    FakeEventSource.instances[0].onmessage?.({ data: JSON.stringify({ containers: [container('r1', 'running')] }) });
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
  }

  function dashCells(): HTMLElement[] {
    return Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('td.no-stats')) as HTMLElement[];
  }

  beforeAll(async () => {
    await show('en');
    fixture.destroy();
    TestBed.resetTestingModule();
    vi.unstubAllGlobals();
  }, WARM_UP_TIMEOUT_MS);

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  for (const [lang, file] of [['de', de], ['fr', fr], ['ja', ja], ['ar', ar]] as const) {
    it(`the ${lang} file has no containers.noStats and the dash cells are named in English`, async () => {
      const containers = (file as { containers?: Record<string, unknown> }).containers ?? {};
      expect(containers['noStats'], `${lang}.json is expected to lack the key (that is the case under test)`).toBeUndefined();
      await show(lang);
      const cells = dashCells();
      expect(cells.length).toBe(2);
      for (const cell of cells) {
        expect(cell.getAttribute('aria-label')).toBe(ENGLISH);
        expect(cell.getAttribute('title')).toBe(ENGLISH);
        expect(cell.getAttribute('aria-label')).not.toBe('containers.noStats');
        expect(cell.textContent?.trim()).toBe('–');
      }
    });
  }

  it('uk is the one other language with the key and names the cells in Ukrainian (not in English)', async () => {
    await show('uk');
    for (const cell of dashCells()) {
      expect(cell.getAttribute('aria-label')).toBe('Статистика недоступна');
      expect(cell.getAttribute('aria-label')).not.toBe(ENGLISH);
    }
  });

  it('a language that is not there at all falls back to English too', async () => {
    await show('xx');
    for (const cell of dashCells()) {
      expect(cell.getAttribute('aria-label')).toBe(ENGLISH);
    }
  });
});
