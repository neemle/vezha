import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { HttpErrorResponse, provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { of, throwError } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { NzModalService } from 'ng-zorro-antd/modal';
import { NzMessageService } from 'ng-zorro-antd/message';
import { IntegrityComponent } from './integrity.component';
import { ClusterService } from '../../core/api/cluster.service';
import { ServerService } from '../../core/api/server.service';
import { Server } from '../../core/models/server.model';

/**
 * VEZHA-198 / VEZHA-151 QA: ng-zorro renders a STRING handed to `message.error` as HTML (the
 * message component binds it with `[innerHTML]`). On the integrity page that string can be text
 * the AGENT reported (`res.error` of a watch save, `status.error` of a diff scan, a refusal the
 * backend relays), so every message sink must show it as text. `errorMessage` is rendered by
 * `{{ }}` (Angular escapes it), so it must stay the RAW text: escaping it too would show `&lt;`.
 */
const HOSTILE = '<img src=x onerror=alert(1)><a href="https://evil.example">click</a> & "q"';
const ESCAPED =
  '&lt;img src=x onerror=alert(1)&gt;&lt;a href=&quot;https://evil.example&quot;&gt;click&lt;/a&gt; &amp; &quot;q&quot;';

const WATCH = {
  id: 'w1', name: 'site', path: '/var/www', createdAt: '2026-01-01T00:00:00Z',
  includes: ['**'], excludes: [], fileCount: 3, sizeBytes: 10,
};
const SNAPSHOTS = {
  snapshots: [
    { timestamp: 'baseline', isBaseline: true, fileCount: 3, sizeBytes: 10 },
    { timestamp: '20260422T040000Z', isBaseline: false, fileCount: 3, sizeBytes: 10 },
  ],
};

const CASE_TIMEOUT_MS = 20_000;
const WARM_UP_TIMEOUT_MS = 60_000;
const WAIT = { timeout: 15_000, interval: 10 };

describe('IntegrityComponent: agent text in a message is escaped (XSS)', { timeout: CASE_TIMEOUT_MS }, () => {
  let fixture: ComponentFixture<IntegrityComponent>;
  let serverService: Record<string, ReturnType<typeof vi.fn>>;
  let modal: { confirm: ReturnType<typeof vi.fn> };
  let message: Record<string, ReturnType<typeof vi.fn>>;

  const server = {
    id: 's1', clusterId: 'c1', name: 'web-01', hostname: 'web-01.example.test', alias: null,
    effectiveLicenseLevel: 'Total',
  } as Server;

  const refusal = (error: unknown = { error: HOSTILE, code: '0x00030030' }) =>
    new HttpErrorResponse({ status: 502, statusText: 'Bad Gateway', error });

  function resetMocks(): void {
    serverService = {
      getById: vi.fn().mockReturnValue(of(server)),
      listIntegrityWatches: vi.fn().mockReturnValue(of({ watches: [WATCH] })),
      listIntegritySnapshots: vi.fn().mockReturnValue(of(SNAPSHOTS)),
      createIntegrityWatch: vi.fn(),
      updateIntegrityWatch: vi.fn(),
      deleteIntegrityWatch: vi.fn(),
      resetIntegrityBaseline: vi.fn(),
      runIntegritySnapshotNow: vi.fn(),
      startIntegrityDiff: vi.fn(),
      getIntegrityDiffStatus: vi.fn(),
      deleteIntegrityDiff: vi.fn().mockReturnValue(of({})),
    };
    modal = { confirm: vi.fn() };
    message = { error: vi.fn(), success: vi.fn(), info: vi.fn(), warning: vi.fn() };
  }

  async function open(): Promise<HTMLElement> {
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
          useValue: { getMyRole: vi.fn().mockReturnValue(of({ role: 'Owner', isPlatformAdmin: false })) },
        },
        { provide: NzModalService, useValue: modal },
        { provide: NzMessageService, useValue: message },
      ],
    }).compileComponents();
    fixture = TestBed.createComponent(IntegrityComponent);
    fixture.componentRef.setInput('clusterId', 'c1');
    fixture.componentRef.setInput('serverId', 's1');
    fixture.detectChanges();
    await vi.waitFor(() => expect(fixture.componentInstance.loading()).toBe(false), WAIT);
    fixture.componentInstance.toggle(fixture.componentInstance.watches()[0]);
    await vi.waitFor(
      () => expect(fixture.componentInstance.uiFor('w1')?.snapshots.length).toBe(2),
      WAIT,
    );
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  }

  /** What ng-zorro does with a string message: it becomes the innerHTML of the toast. */
  function renderedAsHtml(text: string): HTMLElement {
    const toast = document.createElement('div');
    toast.innerHTML = text;
    return toast;
  }

  function expectShownAsText(text: unknown, expected: string): void {
    expect(text).toBe(expected);
    const toast = renderedAsHtml(text as string);
    expect(toast.querySelector('img, a, script')).toBeNull();
    expect(toast.textContent).toBe(expected.replace(ESCAPED, HOSTILE));
  }

  beforeAll(async () => {
    resetMocks();
    await open();
    fixture.destroy();
    TestBed.resetTestingModule();
  }, WARM_UP_TIMEOUT_MS);

  beforeEach(resetMocks);

  afterEach(() => {
    TestBed.resetTestingModule();
  });

  const cmp = () => fixture.componentInstance;

  it('escapes the text the agent reported for a watch that was not saved (res.error)', async () => {
    serverService['createIntegrityWatch'].mockReturnValue(of({ ok: false, error: HOSTILE }));
    await open();
    cmp().openNewWatch();
    cmp().editor.update((s) => s && { ...s, path: '/var/www' });
    await cmp().saveEditor();
    expect(message['error']).toHaveBeenCalledTimes(1);
    expectShownAsText(message['error'].mock.calls[0][0], ESCAPED);
  });

  it('keeps the fixed text of a refused save with no agent text', async () => {
    serverService['createIntegrityWatch'].mockReturnValue(of({ ok: false }));
    await open();
    cmp().openNewWatch();
    cmp().editor.update((s) => s && { ...s, path: '/var/www' });
    await cmp().saveEditor();
    expect(message['error']).toHaveBeenCalledWith('Failed to save watch');
  });

  it('escapes the error of a save that threw (the text the backend relays from the agent)', async () => {
    serverService['updateIntegrityWatch'].mockReturnValue(throwError(() => refusal()));
    await open();
    cmp().openEditWatch(WATCH);
    await cmp().saveEditor();
    expectShownAsText(message['error'].mock.calls[0][0], ESCAPED);
  });

  it('escapes the error of a delete and of a baseline reset', async () => {
    serverService['deleteIntegrityWatch'].mockReturnValue(throwError(() => refusal()));
    serverService['resetIntegrityBaseline'].mockReturnValue(throwError(() => refusal()));
    await open();
    cmp().confirmDeleteWatch(WATCH);
    cmp().confirmResetBaseline(WATCH);
    for (const call of modal.confirm.mock.calls) {
      await (call[0].nzOnOk as () => Promise<void>)();
    }
    expect(message['error']).toHaveBeenCalledTimes(2);
    for (const call of message['error'].mock.calls) expectShownAsText(call[0], ESCAPED);
  });

  it('escapes the error of a snapshot that could not start, and of a snapshot list that could not load', async () => {
    serverService['runIntegritySnapshotNow'].mockReturnValue(throwError(() => refusal()));
    await open();
    await cmp().runSnapshotNow(WATCH);
    expectShownAsText(message['error'].mock.calls[0][0], ESCAPED);

    message['error'].mockClear();
    serverService['listIntegritySnapshots'].mockReturnValue(throwError(() => refusal()));
    // a second watch whose snapshots are not loaded yet: opening it reads them
    cmp().watches.set([{ ...WATCH, id: 'w2' }]);
    cmp().ui.set({
      w2: {
        snapshots: [], fromTs: 'baseline', toTs: '', diffBusy: false, diffStage: '', diff: null,
        runningSnapshot: false, pollTimer: null, buildingBaseline: false,
      },
    });
    cmp().toggle({ ...WATCH, id: 'w2' });
    await vi.waitFor(() => expect(message['error']).toHaveBeenCalledTimes(1), WAIT);
    expectShownAsText(message['error'].mock.calls[0][0], ESCAPED);
  });

  it('escapes the scan error the agent reported for a diff, and the text of a thrown Error', async () => {
    serverService['startIntegrityDiff'].mockReturnValue(of({ reportId: 'r1' }));
    serverService['getIntegrityDiffStatus'].mockReturnValue(of({ status: 'error', error: HOSTILE }));
    await open();
    (cmp() as unknown as { mutateUi(id: string, fn: (u: { toTs: string }) => void): void })
      .mutateUi('w1', (u) => { u.toTs = '20260422T040000Z'; });
    await cmp().generateDiff(WATCH);
    expect(message['error']).toHaveBeenCalledTimes(1);
    const [text, options] = message['error'].mock.calls[0];
    // the translation key is the fixed part; the agent's text follows, as text
    expectShownAsText(text, `integrity.diffFailed: ${ESCAPED}`);
    expect(options).toEqual({ nzDuration: 8000 });
    expect(serverService['deleteIntegrityDiff']).toHaveBeenCalled();
  });

  it('escapes the error of a PDF export that failed (the diff is the agent\'s payload)', async () => {
    await open();
    // throws only when the PDF export calls it: the table of the open diff calls `hash.slice` too, and an Error
    // thrown while the template renders reaches vitest as an unhandled error (a red run)
    const poisoned = {
      path: '/a', size: 1,
      hash: {
        slice: () => {
          if (new Error().stack?.includes('exportPdf')) throw new Error(HOSTILE);
          return 'h';
        },
      },
    };
    (cmp() as unknown as { mutateUi(id: string, fn: (u: { diff: unknown }) => void): void })
      .mutateUi('w1', (u) => {
        u.diff = {
          from: 'baseline', to: '20260422T040000Z', addedCount: 1, changedCount: 0, deletedCount: 0,
          added: [poisoned], changed: [], deleted: [],
        };
      });
    await cmp().exportPdf(WATCH);
    expect(message['error']).toHaveBeenCalledTimes(1);
    expectShownAsText(message['error'].mock.calls[0][0], ESCAPED);
    expect(message['error'].mock.calls[0][1]).toEqual({ nzDuration: 8000 });
  });

  it('shows the page-level error as RAW text for `{{ }}` (Angular escapes it; escaping twice would show &lt;)', async () => {
    serverService['listIntegrityWatches'].mockReturnValue(throwError(() => refusal()));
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
          useValue: { getMyRole: vi.fn().mockReturnValue(of({ role: 'Owner', isPlatformAdmin: false })) },
        },
        { provide: NzModalService, useValue: modal },
        { provide: NzMessageService, useValue: message },
      ],
    }).compileComponents();
    fixture = TestBed.createComponent(IntegrityComponent);
    fixture.componentRef.setInput('clusterId', 'c1');
    fixture.componentRef.setInput('serverId', 's1');
    fixture.detectChanges();
    await vi.waitFor(() => expect(cmp().loading()).toBe(false), WAIT);
    fixture.detectChanges();
    expect(cmp().errorMessage()).toBe(HOSTILE);
    const line = (fixture.nativeElement as HTMLElement).querySelector('.error-message')!;
    expect(line.textContent).toBe(HOSTILE);
    expect(line.querySelector('img, a')).toBeNull();
  });
});
