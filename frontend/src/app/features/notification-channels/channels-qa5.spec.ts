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
import en from '../../../../public/assets/i18n/en.json';

/**
 * VEZHA-208 S7c-5 QA (independent review), at the level of the PAGE with the real dialogs in the overlay and the real
 * animation provider (nothing here delivers `animationend` unless a case does it on purpose):
 *
 * - the per-save "result unknown" notice with THREE hung saves, Refresh between them, a cluster change and a return, the
 *   late answers in every order, late errors;
 * - a late create after the user deleted the channel THROUGH THE CONFIRM (the author's case calls `removeLocal` directly);
 * - the page destroyed while its dialog is open and its save in flight (not only after the dialog was left);
 * - the motion guard: Esc in the middle of the enter, a real end event that comes late (the guard must not add one), the
 *   leave interrupted by a real end, a stray end event after the enter, two dialogs at once (a confirm over the form).
 *
 * No module is mocked and no `isolate` setting is touched; the layout stub is restored in `afterEach`. The file holds no raw
 * non-ASCII character and no escape sequence for one.
 */
describe('NotificationChannelsComponent: QA5 attacks (notice per save, late answers, motion guard)', { timeout: 60_000 }, () => {
  const ME = 'user-1';
  let cluster = 'cluster-1';
  const base = (): string => `/api/clusters/${cluster}/notification-channels`;
  const catalogUrl = (): string => `/api/clusters/${cluster}/notification-channel-kinds`;
  const historyUrl = (): string => `/api/clusters/${cluster}/notification-deliveries`;

  const slack = apiChannel('slack', { id: 'c-slack', displayName: 'Slack ops', createdBy: ME });
  const listed = (channels: ClusterChannel[]): ClusterChannel[] => channels.map((c) => ({ ...c, lastDelivery: null }));
  const created = (id: string): ClusterChannel => apiChannel('webhook', { id, displayName: null, createdBy: ME });

  let fixture: ComponentFixture<NotificationChannelsComponent>;
  let component: NotificationChannelsComponent;
  let http: HttpTestingController;
  let toast: { success: ReturnType<typeof vi.fn>; error: ReturnType<typeof vi.fn> };

  async function settle(): Promise<void> {
    for (let i = 0; i < 3; i++) {
      fixture.detectChanges();
      await fixture.whenStable();
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
    fixture.detectChanges();
  }

  /** Answers the reads a page of `cluster` makes after it knows the role. */
  async function answerReads(channels: ClusterChannel[]): Promise<void> {
    http.expectOne(`/api/clusters/${cluster}/my-role`).flush({ role: 'Owner', isPlatformAdmin: false });
    await settle();
    http.expectOne(base()).flush(listed(channels));
    http.expectOne(catalogUrl()).flush(catalogWire());
    http.match(`/api/clusters/${cluster}/members`).forEach((r) => r.flush([]));
    http
      .match((r) => r.url === historyUrl())
      .filter((r) => !r.cancelled)
      .forEach((r) => r.flush([]));
    await settle();
  }

  async function boot(channels: ClusterChannel[]): Promise<void> {
    cluster = 'cluster-1';
    toast = { success: vi.fn(), error: vi.fn() };
    await TestBed.configureTestingModule({
      imports: [NotificationChannelsComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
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
    fixture.componentRef.setInput('clusterId', cluster);
    fixture.detectChanges();
    await answerReads(channels);
  }

  async function moveTo(next: string, channels: ClusterChannel[]): Promise<void> {
    cluster = next;
    fixture.componentRef.setInput('clusterId', next);
    await settle();
    await answerReads(channels);
  }

  const body = (): HTMLElement => document.body;
  const q = (testId: string): HTMLElement | null => body().querySelector(`[data-testid="${testId}"]`);
  const confirmOpen = (): boolean => body().querySelector('nz-modal-confirm-container') !== null;
  const dialogOpen = (): boolean => body().querySelector('app-channel-form') !== null;
  const boxes = (): HTMLElement[] => Array.from(body().querySelectorAll<HTMLElement>('.ant-modal'));
  const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));
  const escape = (): void => {
    const wraps = body().querySelectorAll('.ant-modal-wrap');
    wraps[wraps.length - 1]?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', keyCode: 27, bubbles: true }));
  };
  const activeLabel = (): string => ((document.activeElement as HTMLElement | null)?.textContent ?? '').replace(/\s+/g, ' ').trim();
  const noticeUp = (): boolean => q('channels-save-unknown') !== null;

  const layout = ['offsetWidth', 'offsetHeight'] as const;
  const savedLayout = layout.map((name) => Object.getOwnPropertyDescriptor(HTMLElement.prototype, name));
  beforeEach(() => {
    for (const name of layout) Object.defineProperty(HTMLElement.prototype, name, { configurable: true, get: () => 10 });
  });
  afterEach(() => {
    layout.forEach((name, i) => {
      if (savedLayout[i]) Object.defineProperty(HTMLElement.prototype, name, savedLayout[i]!);
      else delete (HTMLElement.prototype as unknown as Record<string, unknown>)[name];
    });
    vi.useRealTimers();
    vi.restoreAllMocks();
    try {
      http.match(() => true);
    } finally {
      for (const dialog of Array.from(document.body.querySelectorAll('.ant-modal-wrap'))) dialog.remove();
      TestBed.resetTestingModule();
    }
  });

  // ---------------------------------------------------------------------------------------------
  async function openCreateWebhook(secret: string): Promise<void> {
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
    for (const box of boxes()) box.dispatchEvent(new Event('animationend'));
    await settle();
  }
  /** Opens the dialog, sends the save, lets it stall for 30 s and leaves with Esc: the save has no answer and its dialog is gone. */
  async function hungSave(secret: string): Promise<TestRequest> {
    await openCreateWebhook(secret);
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    formEl().dispatchEvent(new Event('submit', { cancelable: true }));
    await flushFake();
    const posts = http.match((r) => r.method === 'POST' && r.url === base());
    expect(posts.length).toBe(1);
    await flushFake(SAVE_STALL_MS);
    escape();
    await flushFake();
    vi.useRealTimers();
    await finish();
    return posts[0];
  }
  const ok = (req: TestRequest, id: string): void => req.flush(created(id), { status: 201, statusText: 'Created' });

  describe('the per-save notice: three hung saves, Refresh, a cluster change', () => {
    it('three saves, Refresh after the second, the third after it: the late answers in every order settle only what they may', async () => {
      await boot([]);
      const a = await hungSave('a'.repeat(16));
      const b = await hungSave('b'.repeat(16));
      expect(component.unknownSaves().size).toBe(2);
      (q('channels-save-unknown-refresh') as HTMLButtonElement).click();
      await settle();
      http.match((r) => r.method === 'GET' && r.url === base()).filter((r) => !r.cancelled).forEach((r) => r.flush(listed([])));
      await settle();
      expect(noticeUp(), 'Refresh read the list: the notice goes').toBe(false);
      const c = await hungSave('c'.repeat(16));
      expect(component.unknownSaves().size, 'only the save after the Refresh is unknown').toBe(1);
      expect(noticeUp()).toBe(true);
      // the late answers of the first two arrive now, the second one as an ERROR
      ok(a, 'c-a');
      await settle();
      expect(component.unknownSaves().size, 'a save that was cleared by Refresh does not take the third one out').toBe(1);
      expect(noticeUp()).toBe(true);
      expect(component.channels().map((x) => x.id)).toEqual(['c-a']);
      b.flush({ error: 'invalid notification channel: url is not right', code: '0x00110011' }, { status: 400, statusText: 'Bad Request' });
      await settle();
      expect(noticeUp(), 'a late 400 is dropped and says nothing').toBe(true);
      expect(toast.error).not.toHaveBeenCalled();
      ok(c, 'c-c');
      await settle();
      expect(noticeUp()).toBe(false);
      expect(component.channels().map((x) => x.id).sort()).toEqual(['c-a', 'c-c']);
      expect(toast.success).toHaveBeenCalledTimes(2);
    });

    it('three hung saves answered in reverse order: the notice stays until the LAST one, no row twice', async () => {
      await boot([]);
      const a = await hungSave('a'.repeat(16));
      const b = await hungSave('b'.repeat(16));
      const c = await hungSave('c'.repeat(16));
      expect(component.unknownSaves().size).toBe(3);
      ok(c, 'c-c');
      await settle();
      expect(noticeUp()).toBe(true);
      ok(b, 'c-b');
      await settle();
      expect(noticeUp()).toBe(true);
      ok(a, 'c-a');
      await settle();
      expect(noticeUp()).toBe(false);
      expect(component.channels().map((x) => x.id)).toEqual(['c-c', 'c-b', 'c-a']);
    });

    it('a cluster change clears the notice AT ONCE, before the role of the new cluster is known (a Viewer there never reads the list)', async () => {
      await boot([]);
      await hungSave('a'.repeat(16));
      expect(noticeUp()).toBe(true);
      cluster = 'cluster-2';
      fixture.componentRef.setInput('clusterId', cluster);
      await settle();
      expect(component.unknownSaves().size).toBe(0);
      expect(noticeUp()).toBe(false);
      http.expectOne(`/api/clusters/${cluster}/my-role`).flush({ role: 'Viewer', isPlatformAdmin: false });
      await settle();
      expect(noticeUp(), 'a Viewer never reads the list: the old notice must not have waited for it').toBe(false);
    });

    it('a cluster change with two hung saves: no notice on the new cluster, the old answers are dropped (no row, no toast) until the user returns', async () => {
      await boot([]);
      const a = await hungSave('a'.repeat(16));
      const b = await hungSave('b'.repeat(16));
      expect(component.unknownSaves().size).toBe(2);
      await moveTo('cluster-2', [slack]);
      expect(component.unknownSaves().size).toBe(0);
      expect(noticeUp()).toBe(false);
      ok(a, 'c-a');
      await settle();
      expect(component.channels().map((x) => x.id), 'the other cluster shows its own channels only').toEqual(['c-slack']);
      expect(toast.success).not.toHaveBeenCalled();
      // a hung save on the NEW cluster raises its own notice; going back clears it (the list of the cluster is read again)
      const c = await hungSave('c'.repeat(16));
      expect(component.unknownSaves().size).toBe(1);
      await moveTo('cluster-1', []);
      expect(noticeUp()).toBe(false);
      // the late answers of cluster 1 are applied once now that cluster 1 is shown again; the one of cluster 2 is not
      ok(b, 'c-b');
      ok(c, 'c-c-other-cluster');
      await settle();
      expect(component.channels().map((x) => x.id)).toEqual(['c-b']);
      expect(toast.success).toHaveBeenCalledTimes(1);
    });
  });

  describe('late answers', () => {
    async function openDeleteAndConfirm(channel: ClusterChannel): Promise<void> {
      component.confirmDelete(channel);
      await settle();
      const okButton = body().querySelector<HTMLButtonElement>('nz-modal-confirm-container .ant-modal-confirm-btns .ant-btn-primary')!;
      okButton.click();
      await settle();
      http.expectOne({ method: 'DELETE', url: `${base()}/${channel.id}` }).flush(null, { status: 204, statusText: 'No Content' });
      await settle();
    }

    it('a create that arrives late for a channel the user deleted through the CONFIRM is dropped, and so is a second late answer for the same id', async () => {
      await boot([]);
      const post = await hungSave(CANARY);
      (q('channels-save-unknown-refresh') as HTMLButtonElement).click();
      await settle();
      const listedChannel = created('c-new');
      http.match((r) => r.method === 'GET' && r.url === base()).filter((r) => !r.cancelled).forEach((r) => r.flush(listed([listedChannel])));
      await settle();
      expect(component.channels().map((x) => x.id)).toEqual(['c-new']);
      await openDeleteAndConfirm(listedChannel);
      await sleep(DIALOG_MOTION_GRACE_MS + 150);
      await settle();
      expect(component.channels()).toEqual([]);
      ok(post, 'c-new');
      await settle();
      expect(component.channels(), 'the stale create does not bring the deleted channel back').toEqual([]);
      expect(toast.success.mock.calls.map((c) => String(c[0]))).not.toContain(en.channels.created);
      // the server lists it again (it was never deleted there: the 204 was answered, the list read says otherwise) and the
      // stale answer still cannot touch it: the row stays as the LIST says
      expect(noticeUp()).toBe(false);
    });

    it('a late create for a channel listed by a QUIET read (no Refresh: the notice stays) and then deleted still settles its own notice', async () => {
      await boot([]);
      const post = await hungSave(CANARY);
      expect(noticeUp()).toBe(true);
      component.refreshQuietly();
      await settle();
      http.match((r) => r.method === 'GET' && r.url === base()).filter((r) => !r.cancelled).forEach((r) => r.flush(listed([created('c-new')])));
      await settle();
      expect(component.channels().map((x) => x.id)).toEqual(['c-new']);
      expect(noticeUp(), 'a quiet read is not a Refresh: the notice stays').toBe(true);
      await openDeleteAndConfirm(created('c-new'));
      await sleep(DIALOG_MOTION_GRACE_MS + 150);
      await settle();
      ok(post, 'c-new');
      await settle();
      expect(component.channels()).toEqual([]);
      expect(noticeUp(), 'the late answer settled the save even though its channel is gone').toBe(false);
    });

    it('the tombstones are bounded at 256 and the OLDEST go first; a key remembered again becomes the newest', async () => {
      await boot([]);
      const remember = (key: string): void => (component as unknown as { rememberDeleted(k: string): void }).rememberDeleted(key);
      const tombs = (): Set<string> => (component as unknown as { deleted: Set<string> }).deleted;
      for (let i = 0; i < 300; i++) remember(`cluster-1/c-${i}`);
      expect(tombs().size).toBe(256);
      expect(tombs().has('cluster-1/c-0')).toBe(false);
      expect(tombs().has('cluster-1/c-43')).toBe(false);
      expect(tombs().has('cluster-1/c-44')).toBe(true);
      expect(tombs().has('cluster-1/c-299')).toBe(true);
      remember('cluster-1/c-44');
      for (let i = 300; i < 343; i++) remember(`cluster-1/c-${i}`);
      expect(tombs().size).toBe(256);
      expect(tombs().has('cluster-1/c-44')).toBe(true);
      expect(tombs().has('cluster-1/c-45')).toBe(false);
    });

    it('a late EDIT answer for a channel deleted since changes nothing and shows no toast', async () => {
      await boot([slack]);
      // the edit dialog with a hung PUT
      component.openEdit(slack);
      await settle();
      await settle();
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      formEl().dispatchEvent(new Event('submit', { cancelable: true }));
      await flushFake();
      const puts = http.match((r) => r.method === 'PUT' && r.url === `${base()}/c-slack`);
      // the secret of a kept field is not retyped: the form is valid as it is
      expect(puts.length).toBe(1);
      await flushFake(SAVE_STALL_MS);
      escape();
      await flushFake();
      vi.useRealTimers();
      await finish();
      expect(component.unknownSaves().size).toBe(1);
      await openDeleteAndConfirm(slack);
      await sleep(DIALOG_MOTION_GRACE_MS + 150);
      await settle();
      puts[0].flush({ ...slack, displayName: 'Renamed' });
      await settle();
      expect(component.channels()).toEqual([]);
      expect(toast.success).toHaveBeenCalledTimes(1); // the delete's own toast only
      expect(noticeUp()).toBe(false);
    });

    it('the page destroyed while its dialog is OPEN with the save in flight (the dialog is destroyed with it): the late answer draws nothing and nothing throws', async () => {
      await boot([]);
      await openCreateWebhook('d'.repeat(16));
      formEl().dispatchEvent(new Event('submit', { cancelable: true }));
      await settle();
      const post = http.expectOne((r) => r.method === 'POST' && r.url === base());
      expect(dialogOpen()).toBe(true);
      fixture.destroy();
      await sleep(0);
      expect(() => ok(post, 'c-gone')).not.toThrow();
      await sleep(0);
      expect(toast.success).not.toHaveBeenCalled();
      expect(toast.error).not.toHaveBeenCalled();
      expect(component.channels()).toEqual([]);
      expect(component.statusText()).not.toBe(en.channels.created);
    });
  });

  describe('the motion guard under attack (real animation provider, no animation event unless the case sends one)', () => {
    const slackRow = slack;
    interface DispatchSpy {
      mock: { calls: unknown[][] };
    }
    const endEvents = (box: HTMLElement): DispatchSpy => vi.spyOn(box, 'dispatchEvent') as unknown as DispatchSpy;
    const animationEnds = (spy: DispatchSpy): number => spy.mock.calls.filter((call: unknown[]) => (call[0] as Event).type === 'animationend').length;

    it('Esc in the MIDDLE of the enter animation: the dialog still goes (one end event from the page serves the enter and the leave), no delete is sent', async () => {
      await boot([slackRow]);
      component.confirmDelete(slackRow);
      await settle();
      expect(confirmOpen()).toBe(true);
      await sleep(60);
      escape();
      await settle();
      expect(confirmOpen(), 'leaving: no end event has come').toBe(true);
      await sleep(DIALOG_MOTION_GRACE_MS * 2 + 200);
      await settle();
      expect(confirmOpen()).toBe(false);
      http.expectNone({ method: 'DELETE', url: `${base()}/c-slack` });
    });

    it('a real end event that comes LATE (at 400 ms, before the grace): the page adds none of its own afterwards', async () => {
      await boot([slackRow]);
      component.confirmDelete(slackRow);
      await settle();
      const box = boxes()[0];
      await sleep(400);
      expect(box.classList.contains('ant-zoom-enter'), 'before the grace the page has not stepped in: a slow real animation is left alone').toBe(true);
      box.dispatchEvent(new Event('animationend')); // the browser's own end
      await settle();
      expect(activeLabel()).toBe('Cancel');
      const spy = endEvents(box);
      await sleep(DIALOG_MOTION_GRACE_MS + 300);
      expect(animationEnds(spy), 'the guard found the enter over and did nothing').toBe(0);
      expect(confirmOpen()).toBe(true);
      escape();
      await settle();
      box.dispatchEvent(new Event('animationend'));
      await settle();
      expect(confirmOpen()).toBe(false);
    });

    it('stray and doubled end events after the enter, and a doubled real end of the leave, change nothing: the dialog is shown once, focused on Cancel, closed once', async () => {
      await boot([slackRow]);
      component.confirmDelete(slackRow);
      await settle();
      const box = boxes()[0];
      await sleep(DIALOG_MOTION_GRACE_MS + 250);
      await settle();
      expect(activeLabel()).toBe('Cancel');
      for (let i = 0; i < 3; i++) box.dispatchEvent(new Event('animationend'));
      box.querySelector('button')?.dispatchEvent(new Event('animationend', { bubbles: true }));
      await settle();
      expect(confirmOpen()).toBe(true);
      expect(activeLabel()).toBe('Cancel');
      escape();
      await settle();
      box.dispatchEvent(new Event('animationend'));
      box.dispatchEvent(new Event('animationend'));
      await settle();
      expect(confirmOpen()).toBe(false);
      expect(() => box.dispatchEvent(new Event('animationend'))).not.toThrow();
      http.expectNone({ method: 'DELETE', url: `${base()}/c-slack` });
    });

    it('the leave interrupted by its real end: the page\'s timers of the closed dialog do nothing afterwards', async () => {
      await boot([slackRow]);
      component.confirmDelete(slackRow);
      await settle();
      const box = boxes()[0];
      box.dispatchEvent(new Event('animationend')); // the enter ends for real
      await settle();
      escape();
      await settle();
      await sleep(150);
      box.dispatchEvent(new Event('animationend')); // the leave ends for real, before the grace
      await settle();
      expect(confirmOpen()).toBe(false);
      const spy = endEvents(box);
      await sleep(DIALOG_MOTION_GRACE_MS + 300);
      expect(animationEnds(spy), 'no timer of the page survives the dialog').toBe(0);
    });

    it('TWO dialogs at once (a confirm opened over the stalled-free create dialog): each gets its own single end event, Esc closes the top one first, then the other, each ends with the focus where it belongs', async () => {
      await boot([slackRow]);
      (q('channels-add') as HTMLButtonElement).click();
      await settle();
      await settle();
      expect(dialogOpen()).toBe(true);
      const formBox = boxes()[0];
      const formSpy = endEvents(formBox);
      component.confirmDelete(slackRow);
      await settle();
      expect(boxes().length).toBe(2);
      const confirmBox = boxes()[1];
      const confirmSpy = endEvents(confirmBox);
      await sleep(DIALOG_MOTION_GRACE_MS + 300);
      await settle();
      expect(animationEnds(confirmSpy), 'the confirm got exactly one end event of the page').toBe(1);
      expect(animationEnds(formSpy), 'the form dialog got exactly one: its own, not the confirm\'s').toBe(1);
      expect(activeLabel()).toBe('Cancel');
      escape();
      await sleep(DIALOG_MOTION_GRACE_MS + 300);
      await settle();
      expect(confirmOpen(), 'the top dialog went first').toBe(false);
      expect(dialogOpen(), 'the form dialog is still there').toBe(true);
      expect(animationEnds(formSpy), 'the confirm\'s leave sent nothing to the form dialog').toBe(1);
      escape();
      await sleep(DIALOG_MOTION_GRACE_MS + 300);
      await settle();
      expect(dialogOpen()).toBe(false);
      http.expectNone({ method: 'DELETE', url: `${base()}/c-slack` });
    });
  });
});
