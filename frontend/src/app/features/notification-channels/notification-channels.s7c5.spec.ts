import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, signal } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting, TestRequest } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { NotificationChannelsComponent } from './notification-channels.component';
import { SAVE_STALL_MS } from './channel-form.component';
import { AuthService } from '../../core/auth/auth.service';
import { DIALOG_MOTION_GRACE_MS } from '../../core/utils/dialog-a11y';
import { ClusterChannel } from '../../core/models/notification-channel.model';
import { CANARY, apiChannel, catalogKind, catalogWire, validValue } from './testing/channel-fixtures.testing';
import { HOSTILE_PATTERNS, RegExpSpy, spyOnRegExp } from './testing/regexp-spy.testing';
import en from '../../../../public/assets/i18n/en.json';

/**
 * VEZHA-208 S7c-5, at the level of the PAGE (the real dialogs in the overlay, the real form, HTTP by HttpTestingController):
 *
 * QA4-4: a dialog must not depend on an animation event. The browser here has real animations (the provider is the real
 * one) and NO `animationend` is ever delivered, as when a style sheet or an extension switches animations off: the dialogs
 * must still be shown, focus Cancel (the confirms) and close on Esc. And with `prefers-reduced-motion` they skip the
 * animation altogether (no timer is waited for).
 * QA4-3: the "result unknown" notice is kept per save.
 * QA4-6: what is cheap of the rest.
 * S7c-5: the hostile patterns of the review rounds in the catalog the page reads: nothing is built from them.
 *
 * No module is mocked here and no `isolate` setting is touched: the specs of a worker share one module registry; the
 * layout stub, `matchMedia` and the RegExp spy are put back in `afterEach`.
 *
 * Planted failures (each turns a case red): `guardDialogMotion` not called for the confirms or for the form dialog; its
 * enter or leave branch removed; the grace made longer than the wait of the spec; `nzNoAnimation` not set from
 * `prefersReducedMotion()`; the notice cleared by an unrelated save again; the late answer clearing every entry; the
 * tombstone not recorded; the destroyed flag not read.
 */
describe('NotificationChannelsComponent: S7c-5 (motion, per-save notice, no pattern run)', () => {
  const CLUSTER = 'cluster-1';
  const ME = 'user-1';
  const BASE = `/api/clusters/${CLUSTER}/notification-channels`;
  const CATALOG_URL = `/api/clusters/${CLUSTER}/notification-channel-kinds`;
  const HISTORY_URL = `/api/clusters/${CLUSTER}/notification-deliveries`;

  const slack = apiChannel('slack', { id: 'c-slack', displayName: 'Slack ops', createdBy: ME });
  const listed = (channels: ClusterChannel[]): ClusterChannel[] => channels.map((c) => ({ ...c, lastDelivery: null }));
  const created = (id: string): ClusterChannel => apiChannel('webhook', { id, displayName: null, createdBy: ME });

  let fixture: ComponentFixture<NotificationChannelsComponent>;
  let component: NotificationChannelsComponent;
  let http: HttpTestingController;
  let toast: { success: ReturnType<typeof vi.fn>; error: ReturnType<typeof vi.fn> };
  let spy: RegExpSpy | undefined;

  async function settle(): Promise<void> {
    for (let i = 0; i < 3; i++) {
      fixture.detectChanges();
      await fixture.whenStable();
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
    fixture.detectChanges();
  }

  async function boot(channels: ClusterChannel[], catalog: Record<string, unknown> = catalogWire() as unknown as Record<string, unknown>): Promise<void> {
    toast = { success: vi.fn(), error: vi.fn() };
    await TestBed.configureTestingModule({
      imports: [NotificationChannelsComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(), // REAL animations: nothing here delivers `animationend` unless a case does it on purpose
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        { provide: NzMessageService, useValue: toast },
        { provide: AuthService, useValue: { currentUser: signal({ id: ME, email: 'me@example.org', name: 'Me', isPlatformAdmin: false }) } },
      ],
    }).compileComponents();
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', en);
    translate.use('en');
    http = TestBed.inject(HttpTestingController);
    fixture = TestBed.createComponent(NotificationChannelsComponent);
    component = fixture.componentInstance;
    fixture.componentRef.setInput('clusterId', CLUSTER);
    fixture.detectChanges();
    http.expectOne(`/api/clusters/${CLUSTER}/my-role`).flush({ role: 'Owner', isPlatformAdmin: false });
    await settle();
    http.expectOne(BASE).flush(listed(channels));
    http.expectOne(CATALOG_URL).flush(catalog);
    http.match(`/api/clusters/${CLUSTER}/members`).forEach((r) => r.flush([]));
    http
      .match((r) => r.url === HISTORY_URL)
      .filter((r) => !r.cancelled)
      .forEach((r) => r.flush([]));
    await settle();
  }

  const body = (): HTMLElement => document.body;
  const q = (testId: string): HTMLElement | null => body().querySelector(`[data-testid="${testId}"]`);
  const dialogOpen = (): boolean => body().querySelector('app-channel-form') !== null;
  const confirmOpen = (): boolean => body().querySelector('nz-modal-confirm-container') !== null;
  const modalBox = (): HTMLElement | null => body().querySelector<HTMLElement>('.ant-modal');
  const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));
  const escape = (): void => {
    body().querySelector('.ant-modal-wrap')?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', keyCode: 27, bubbles: true }));
  };
  const activeLabel = (): string => ((document.activeElement as HTMLElement | null)?.textContent ?? '').replace(/\s+/g, ' ').trim();
  const activeInside = (): boolean => {
    const active = document.activeElement;
    return active !== null && (body().querySelector('.ant-modal-wrap')?.contains(active) ?? false);
  };

  // jsdom has no layout: the CDK focus trap finds nothing focusable unless elements have a size (as in the other dialog specs)
  const layout = ['offsetWidth', 'offsetHeight'] as const;
  const savedLayout = layout.map((name) => Object.getOwnPropertyDescriptor(HTMLElement.prototype, name));
  const savedMatchMedia = Object.getOwnPropertyDescriptor(window, 'matchMedia');
  beforeEach(() => {
    for (const name of layout) Object.defineProperty(HTMLElement.prototype, name, { configurable: true, get: () => 10 });
  });
  afterEach(() => {
    layout.forEach((name, i) => {
      if (savedLayout[i]) Object.defineProperty(HTMLElement.prototype, name, savedLayout[i]!);
      else delete (HTMLElement.prototype as unknown as Record<string, unknown>)[name];
    });
    if (savedMatchMedia) Object.defineProperty(window, 'matchMedia', savedMatchMedia);
    else delete (window as unknown as Record<string, unknown>)['matchMedia'];
    spy?.restore();
    spy = undefined;
    vi.useRealTimers();
    try {
      http.match(() => true);
    } finally {
      for (const dialog of Array.from(document.body.querySelectorAll('.ant-modal-wrap'))) dialog.remove();
      TestBed.resetTestingModule();
    }
  });

  function reduceMotion(reduce: boolean): void {
    Object.defineProperty(window, 'matchMedia', {
      configurable: true,
      writable: true,
      value: (query: string) => ({
        matches: reduce && query.includes('prefers-reduced-motion'),
        media: query,
        onchange: null,
        addEventListener: () => undefined,
        removeEventListener: () => undefined,
        addListener: () => undefined,
        removeListener: () => undefined,
        dispatchEvent: () => false,
      }),
    });
  }

  // ---------------------------------------------------------------------------------------------
  describe('QA4-4: no dialog waits for an animation event', () => {
    it('a CONFIRM with real animations and no animation event: it is shown (the enter class goes), the focus is on Cancel, Esc closes it', async () => {
      await boot([slack]);
      component.confirmDelete(slack);
      await settle();
      expect(confirmOpen()).toBe(true);
      expect(modalBox()!.classList.contains('ant-zoom-enter'), 'the setup: the enter animation is under way and its end never comes').toBe(true);
      await sleep(DIALOG_MOTION_GRACE_MS + 250);
      await settle();
      expect(modalBox()!.classList.contains('ant-zoom-enter'), 'the page finished the enter itself').toBe(false);
      expect(activeInside(), `the focus is in the dialog (it is on "${activeLabel()}")`).toBe(true);
      expect(activeLabel()).toBe('Cancel');
      escape();
      await settle();
      expect(confirmOpen(), 'still leaving: its end never comes either').toBe(true);
      await sleep(DIALOG_MOTION_GRACE_MS + 250);
      await settle();
      expect(confirmOpen(), 'the page finished the leave itself').toBe(false);
      http.expectNone(`${BASE}/c-slack`); // Esc is Cancel: nothing was deleted
    });

    it('the test-send CONFIRM (a kind that raises an incident) is the same: Cancel focused, Esc closes', async () => {
      const pager = apiChannel('pagerduty', { id: 'c-pd', displayName: 'Pager', createdBy: ME });
      await boot([pager]);
      component.requestTest(pager);
      await settle();
      expect(confirmOpen()).toBe(true);
      await sleep(DIALOG_MOTION_GRACE_MS + 250);
      await settle();
      expect(activeLabel()).toBe('Cancel');
      escape();
      await sleep(DIALOG_MOTION_GRACE_MS + 250);
      await settle();
      expect(confirmOpen()).toBe(false);
      http.expectNone(`${BASE}/c-pd/test`);
    });

    it('the create / edit DIALOG: shown with no animation event, and Esc closes it', async () => {
      await boot([]);
      (q('channels-add') as HTMLButtonElement).click();
      await settle();
      expect(dialogOpen()).toBe(true);
      await sleep(DIALOG_MOTION_GRACE_MS + 250);
      await settle();
      expect(modalBox()!.classList.contains('ant-zoom-enter')).toBe(false);
      expect(activeInside(), `the focus is in the dialog (it is on "${activeLabel()}")`).toBe(true);
      escape();
      await sleep(DIALOG_MOTION_GRACE_MS + 250);
      await settle();
      expect(dialogOpen(), 'Esc closed it without any animation event').toBe(false);
      expect(component.saveUnknown()).toBe(false);
    });

    it('with real animations that END, nothing changes: the page does not cut a running animation short before its end event', async () => {
      await boot([slack]);
      component.confirmDelete(slack);
      await settle();
      // the browser delivers the end of the enter, as it does when animations run
      modalBox()!.dispatchEvent(new Event('animationend'));
      await settle();
      expect(modalBox()!.classList.contains('ant-zoom-enter')).toBe(false);
      expect(activeLabel()).toBe('Cancel');
      escape();
      await settle();
      modalBox()?.dispatchEvent(new Event('animationend'));
      await settle();
      expect(confirmOpen()).toBe(false);
      // and no timer of the page is left to act on a dialog that is gone: waiting past the grace changes nothing
      await sleep(DIALOG_MOTION_GRACE_MS + 150);
      expect(confirmOpen()).toBe(false);
    });

    it('prefers-reduced-motion: the confirm is shown, focused on Cancel and closed by Esc with NO wait for any timer or event', async () => {
      reduceMotion(true);
      await boot([slack]);
      component.confirmDelete(slack);
      expect(modalBox()!.classList.contains('ant-zoom-enter'), 'no enter animation at all').toBe(false);
      await settle();
      expect(activeLabel()).toBe('Cancel');
      escape();
      await settle();
      expect(confirmOpen(), 'closed at once').toBe(false);
    });

    it('prefers-reduced-motion: the create dialog opens and closes at once too', async () => {
      reduceMotion(true);
      await boot([]);
      (q('channels-add') as HTMLButtonElement).click();
      await settle();
      expect(dialogOpen()).toBe(true);
      expect(modalBox()!.classList.contains('ant-zoom-enter')).toBe(false);
      escape();
      await settle();
      expect(dialogOpen()).toBe(false);
    });

    it('no preference (matchMedia says "no"): the animation runs as before (the enter class is there until its end)', async () => {
      reduceMotion(false);
      await boot([slack]);
      component.confirmDelete(slack);
      await settle();
      expect(modalBox()!.classList.contains('ant-zoom-enter')).toBe(true);
      modalBox()!.dispatchEvent(new Event('animationend'));
      await settle();
      escape();
      await settle();
      modalBox()?.dispatchEvent(new Event('animationend'));
      await settle();
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('QA4-3: the "result unknown" notice is kept per save', () => {
    async function openCreateWebhook(secret = CANARY): Promise<void> {
      (q('channels-add') as HTMLButtonElement).click();
      await settle();
      await settle();
      const modal = (component as unknown as { modal: NzModalService }).modal;
      (modal.openModals[modal.openModals.length - 1].getContentComponent() as unknown as { onKind(id: string): void }).onKind('webhook');
      await settle();
      const set = (name: string, value: string): void => {
        const el = q(`channel-input-${name}`) as HTMLInputElement;
        el.value = value;
        el.dispatchEvent(new Event('input', { bubbles: true }));
      };
      set('url', validValue(catalogKind('webhook')!, 'url'));
      set('secret', secret);
      await settle();
    }
    const formEl = (): HTMLFormElement => body().querySelector('form[data-testid="channel-form"]') as HTMLFormElement;
    async function flushFake(ms = 0): Promise<void> {
      await vi.advanceTimersByTimeAsync(ms);
      fixture.detectChanges();
      await Promise.resolve();
      fixture.detectChanges();
    }
    async function finish(): Promise<void> {
      await sleep(60);
      for (const dialog of Array.from(document.body.querySelectorAll('.ant-modal'))) dialog.dispatchEvent(new Event('animationend'));
      await settle();
    }
    /** Opens the dialog, sends the save, lets it stall for 30 s and leaves with Esc: the save has no answer and its dialog is gone. */
    async function hungSave(secret: string): Promise<TestRequest> {
      await openCreateWebhook(secret);
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      formEl().dispatchEvent(new Event('submit', { cancelable: true }));
      await flushFake();
      const posts = http.match((r) => r.method === 'POST' && r.url === BASE);
      expect(posts.length).toBe(1);
      await flushFake(SAVE_STALL_MS);
      escape();
      await flushFake();
      vi.useRealTimers();
      await finish();
      return posts[0];
    }
    const noticeUp = (): boolean => q('channels-save-unknown') !== null;

    it('two saves left unanswered: two entries; the late answer of the FIRST settles the first only, the notice stays for the second, the last answer clears it', async () => {
      await boot([]);
      const first = await hungSave('f'.repeat(16));
      expect(component.unknownSaves().size).toBe(1);
      const second = await hungSave('s'.repeat(16));
      expect(component.unknownSaves().size).toBe(2);
      expect(noticeUp()).toBe(true);
      first.flush(created('c-one'), { status: 201, statusText: 'Created' });
      await settle();
      expect(component.unknownSaves().size, 'the second save is still unknown').toBe(1);
      expect(noticeUp()).toBe(true);
      expect(component.channels().map((c) => c.id)).toEqual(['c-one']);
      second.flush(created('c-two'), { status: 201, statusText: 'Created' });
      await settle();
      expect(component.unknownSaves().size).toBe(0);
      expect(noticeUp()).toBe(false);
      expect(component.channels().map((c) => c.id).sort()).toEqual(['c-one', 'c-two']);
    });

    it('an unrelated ordinary save that succeeds leaves the notice of the unanswered one (and then the late answer clears it)', async () => {
      await boot([]);
      const first = await hungSave('f'.repeat(16));
      await openCreateWebhook('s'.repeat(16));
      formEl().dispatchEvent(new Event('submit', { cancelable: true }));
      await settle();
      const posts = http.match((r) => r.method === 'POST' && r.url === BASE);
      expect(posts.length).toBe(1);
      posts[0].flush(created('c-two'), { status: 201, statusText: 'Created' });
      await settle();
      await finish();
      expect(component.channels().map((c) => c.id)).toEqual(['c-two']);
      expect(noticeUp(), 'the first save still has no answer').toBe(true);
      first.flush(created('c-one'), { status: 201, statusText: 'Created' });
      await settle();
      expect(noticeUp()).toBe(false);
    });

    it('Refresh clears every entry (the list is read now), and a late answer after it finds nothing to clear and adds the row once', async () => {
      await boot([]);
      const first = await hungSave('f'.repeat(16));
      const second = await hungSave('s'.repeat(16));
      expect(component.unknownSaves().size).toBe(2);
      (q('channels-save-unknown-refresh') as HTMLButtonElement).click();
      await settle();
      expect(component.unknownSaves().size).toBe(0);
      http.match((r) => r.method === 'GET' && r.url === BASE).filter((r) => !r.cancelled).forEach((r) => r.flush(listed([])));
      await settle();
      first.flush(created('c-one'), { status: 201, statusText: 'Created' });
      second.flush(created('c-two'), { status: 201, statusText: 'Created' });
      await settle();
      expect(component.channels().map((c) => c.id).sort()).toEqual(['c-one', 'c-two']);
      expect(noticeUp()).toBe(false);
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('QA4-6: late answers', () => {
    async function openCreateWebhook(): Promise<void> {
      (q('channels-add') as HTMLButtonElement).click();
      await settle();
      await settle();
      const modal = (component as unknown as { modal: NzModalService }).modal;
      (modal.openModals[0].getContentComponent() as unknown as { onKind(id: string): void }).onKind('webhook');
      await settle();
      for (const [name, value] of [['url', validValue(catalogKind('webhook')!, 'url')], ['secret', CANARY]] as const) {
        const el = q(`channel-input-${name}`) as HTMLInputElement;
        el.value = value;
        el.dispatchEvent(new Event('input', { bubbles: true }));
      }
      await settle();
    }
    async function leaveHung(): Promise<TestRequest> {
      await openCreateWebhook();
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      (body().querySelector('form[data-testid="channel-form"]') as HTMLFormElement).dispatchEvent(new Event('submit', { cancelable: true }));
      await vi.advanceTimersByTimeAsync(0);
      const post = http.expectOne((r) => r.method === 'POST' && r.url === BASE);
      await vi.advanceTimersByTimeAsync(SAVE_STALL_MS);
      escape();
      await vi.advanceTimersByTimeAsync(0);
      vi.useRealTimers();
      await sleep(60);
      for (const dialog of Array.from(document.body.querySelectorAll('.ant-modal'))) dialog.dispatchEvent(new Event('animationend'));
      await settle();
      return post;
    }

    it('a channel the user deleted stays deleted when the late create arrives; another channel\'s late answer is still applied', async () => {
      await boot([]);
      const post = await leaveHung();
      (q('channels-save-unknown-refresh') as HTMLButtonElement).click();
      await settle();
      http.match((r) => r.method === 'GET' && r.url === BASE).filter((r) => !r.cancelled).forEach((r) => r.flush(listed([created('c-new')])));
      await settle();
      (component as unknown as { removeLocal(id: string): void }).removeLocal('c-new');
      await settle();
      post.flush(created('c-new'), { status: 201, statusText: 'Created' });
      await settle();
      expect(component.channels()).toEqual([]);
      expect(toast.success).not.toHaveBeenCalled();
      // an answer for a channel nobody deleted is news
      const other = await leaveHung();
      other.flush(created('c-other'), { status: 201, statusText: 'Created' });
      await settle();
      expect(component.channels().map((c) => c.id)).toEqual(['c-other']);
      expect(toast.success).toHaveBeenCalledTimes(1);
    });

    it('a late answer after the page is destroyed draws nothing and says nothing (no toast, no status, no list)', async () => {
      await boot([]);
      const post = await leaveHung();
      fixture.destroy();
      expect(() => post.flush(created('c-new'), { status: 201, statusText: 'Created' })).not.toThrow();
      await sleep(0);
      expect(toast.success).not.toHaveBeenCalled();
      expect(toast.error).not.toHaveBeenCalled();
      expect(component.channels()).toEqual([]);
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('S7c-5: the hostile patterns of the review rounds in the catalog the page reads', () => {
    it('the page boots with them, the form opens and takes a 1000-character value, the value goes to the server, nothing is built from a pattern', async () => {
      const wire = catalogWire();
      const webhook = wire.kinds.find((k) => k.kind === 'webhook')!;
      webhook.fields.forEach((f, i) => {
        if (!f.secret && f.input !== 'select') f.pattern = HOSTILE_PATTERNS[i % HOSTILE_PATTERNS.length];
      });
      spy = spyOnRegExp();
      await boot([], wire as unknown as Record<string, unknown>);
      (q('channels-add') as HTMLButtonElement).click();
      await settle();
      await settle();
      const modal = (component as unknown as { modal: NzModalService }).modal;
      (modal.openModals[0].getContentComponent() as unknown as { onKind(id: string): void }).onKind('webhook');
      await settle();
      const url = q('channel-input-url') as HTMLInputElement;
      url.value = `https://hooks.example.org/${'a'.repeat(1000)}`;
      url.dispatchEvent(new Event('input', { bubbles: true }));
      const secret = q('channel-input-secret') as HTMLInputElement;
      secret.value = 's'.repeat(16);
      secret.dispatchEvent(new Event('input', { bubbles: true }));
      await settle();
      expect(body().querySelectorAll('app-channel-form [pattern]').length).toBe(0);
      (body().querySelector('form[data-testid="channel-form"]') as HTMLFormElement).dispatchEvent(new Event('submit', { cancelable: true }));
      await settle();
      const post = http.expectOne((r) => r.method === 'POST' && r.url === BASE);
      expect((post.request.body as { config: Record<string, string> }).config['url']).toContain('a'.repeat(1000));
      post.flush({ error: 'invalid notification channel: url is not right', code: '0x00110011' }, { status: 400, statusText: 'Bad Request' });
      await settle();
      expect((q('channel-error-url') as HTMLElement).textContent).toContain('is not right');
      const pieces = ['a{1000}', 'a{0,100}', '(unclosed', '(a+)+', '(a*)*', '(?=a)', '(a)\\1', '(.*?)*', '\\S{1000}'];
      expect(spy.sources.filter((s) => HOSTILE_PATTERNS.includes(s) || pieces.some((piece) => s.includes(piece)))).toEqual([]);
    });
  });
});
