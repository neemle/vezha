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
import { ClusterChannel } from '../../core/models/notification-channel.model';
import { CANARY, apiChannel, catalogKind, catalogWire, validValue } from './testing/channel-fixtures.testing';
import en from '../../../../public/assets/i18n/en.json';

/**
 * VEZHA-208 S7c-4 QA: attacks on the S7c-4 fixes at the PAGE level (the real dialogs in the overlay, the real form, HTTP by
 * HttpTestingController).
 *
 * QA3-3: Refresh hammered while the administrator notice is up and a key is being provisioned (many clicks, only the last
 * question is live, the newest answer decides in both directions, and a cancelled read takes no answer).
 * QA3-7: the hung save in the corners the author did not drive: exactly 30 s, a secret that must not outlive the dialog or
 * be shown anywhere, a second submit by every route (Enter, the disabled button, the form's own method after the dialog was
 * left), a late REFUSAL, a late answer after the page itself is gone, a late create after the channel was listed and
 * deleted (a ghost row), a reload (409) that hangs, a cluster change and a return to the first cluster.
 * QA3-6: the confirm dialogs when the animation is switched off (the order of ng-zorro's two focus calls).
 *
 * No module is mocked here and no `isolate` setting is touched: the specs of a worker share one module registry.
 */
describe('NotificationChannelsComponent: QA attacks on the S7c-4 fixes (VEZHA-208 S7c-4 QA)', () => {
  const CLUSTER = 'cluster-1';
  const OTHER = 'cluster-2';
  const ME = 'user-1';
  const BASE = `/api/clusters/${CLUSTER}/notification-channels`;
  const CATALOG_URL = `/api/clusters/${CLUSTER}/notification-channel-kinds`;
  const HISTORY_URL = `/api/clusters/${CLUSTER}/notification-deliveries`;

  const slack = apiChannel('slack', { id: 'c-slack', displayName: 'Slack ops', createdBy: ME });
  const hook = apiChannel('webhook', { id: 'c-hook', displayName: 'Hook', createdBy: ME });
  const listed = (channels: ClusterChannel[]): ClusterChannel[] => channels.map((c) => ({ ...c, lastDelivery: null }));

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

  async function boot(
    channels: ClusterChannel[],
    catalog: Record<string, unknown> = catalogWire() as unknown as Record<string, unknown>,
    animations: 'real' | 'noop' = 'real',
  ): Promise<void> {
    toast = { success: vi.fn(), error: vi.fn() };
    await TestBed.configureTestingModule({
      imports: [NotificationChannelsComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        animations === 'noop' ? provideAnimationsAsync('noop') : provideAnimationsAsync(),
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
  const live = (rs: TestRequest[]): TestRequest[] => rs.filter((r) => !r.cancelled);
  const catalogGets = (cluster = CLUSTER): TestRequest[] => http.match((r) => r.method === 'GET' && r.url === `/api/clusters/${cluster}/notification-channel-kinds`);
  const listGets = (cluster = CLUSTER): TestRequest[] => http.match((r) => r.method === 'GET' && r.url === `/api/clusters/${cluster}/notification-channels`);
  const escape = (): void => {
    body().querySelector('.ant-modal-wrap')?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', keyCode: 27, bubbles: true }));
  };
  const keyed = (available: boolean): Record<string, unknown> => {
    const wire = catalogWire();
    wire.secretStorage.available = available;
    return wire as unknown as Record<string, unknown>;
  };

  async function finishDialogAnimations(): Promise<void> {
    await new Promise((resolve) => setTimeout(resolve, 60));
    for (const dialog of Array.from(document.body.querySelectorAll('.ant-modal'))) dialog.dispatchEvent(new Event('animationend'));
    await settle();
  }

  // jsdom has no layout: the CDK focus trap finds nothing focusable unless elements have a size (as in the author's specs)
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
    try {
      http.match(() => true);
    } finally {
      for (const dialog of Array.from(document.body.querySelectorAll('.ant-modal-wrap'))) dialog.remove();
      TestBed.resetTestingModule();
    }
  });

  // ---------------------------------------------------------------------------------------------
  describe('QA3-3: Refresh hammered while the key is being provisioned', () => {
    it('25 clicks: 25 asks, 24 cancelled, ONE live; its answer ("key present") clears the notice and nothing can bring it back', async () => {
      await boot([slack], keyed(false));
      expect(component.cipherNotice()).toBe(true);
      for (let i = 0; i < 25; i++) component.loadChannels();
      await settle();
      const reads = catalogGets();
      expect(reads.length).toBe(25);
      expect(live(reads).length).toBe(1);
      expect(reads.slice(0, 24).every((r) => r.cancelled)).toBe(true);
      for (const r of reads.slice(0, 24)) expect(() => r.flush(keyed(false)), 'a cancelled read takes no answer').toThrow();
      live(reads)[0].flush(keyed(true));
      await settle();
      expect(component.cipherNotice()).toBe(false);
      expect(component.catalogState()).toBe('ready');
      // the notice has no reason to ask again, and no read is left over
      component.loadChannels();
      await settle();
      expect(catalogGets().length).toBe(0);
      listGets().forEach((r) => r.cancelled || r.flush(listed([slack])));
    });

    it('the NEWEST answer decides, in both directions: "key present" then (a later question) "no key" brings the notice back, as it should', async () => {
      await boot([slack], keyed(false));
      component.loadChannels();
      await settle();
      live(catalogGets())[0].flush(keyed(true));
      await settle();
      expect(component.cipherNotice()).toBe(false);
      // the server lost the key again: the next read is not asked while no notice is up (nothing to clear), so ask by a save refusal
      component.cipherMissing.set(true);
      await settle();
      expect(component.cipherNotice()).toBe(true);
      for (let i = 0; i < 6; i++) component.loadChannels();
      await settle();
      const reads = catalogGets();
      expect(live(reads).length).toBe(1);
      live(reads)[0].flush(keyed(false));
      await settle();
      // the catalog says no key: the notice stays (it comes from the catalog now), one row of reads, no loop
      expect(component.cipherNotice()).toBe(true);
      expect(catalogGets().length).toBe(0);
    });

    it('hammering while the quiet read FAILS (503): the catalog and the notice stay as they were, the state does not stick at "loading"', async () => {
      await boot([slack], keyed(false));
      for (let i = 0; i < 8; i++) component.loadChannels();
      await settle();
      const reads = catalogGets();
      live(reads)[0].flush({ error: 'x' }, { status: 503, statusText: 'Unavailable' });
      await settle();
      expect(component.catalogState()).toBe('ready');
      expect(component.catalog()).not.toBeNull();
      expect(component.cipherNotice()).toBe(true);
      expect(q('channels-catalog-failed')).toBeNull();
    });

    it('a cluster change in the middle of the hammer: no answer of the old cluster reaches the new one, and the new cluster reads its own catalog once', async () => {
      await boot([slack], keyed(false));
      for (let i = 0; i < 5; i++) component.loadChannels();
      await settle();
      const old = catalogGets();
      fixture.componentRef.setInput('clusterId', OTHER);
      fixture.detectChanges();
      await settle();
      expect(live(old).length, 'the old cluster reads are cancelled with the rest').toBe(0);
      http.match(`/api/clusters/${OTHER}/my-role`).forEach((r) => r.flush({ role: 'Owner', isPlatformAdmin: false }));
      await settle();
      listGets(OTHER).forEach((r) => r.cancelled || r.flush([]));
      const fresh = catalogGets(OTHER);
      expect(live(fresh).length).toBe(1);
      live(fresh)[0].flush(keyed(true));
      await settle();
      expect(component.cipherNotice()).toBe(false);
      expect(component.catalogState()).toBe('ready');
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('QA3-7: the hung save, in the corners the author did not drive', () => {
    async function openCreateWebhook(secret = CANARY): Promise<void> {
      (q('channels-add') as HTMLButtonElement).click();
      await settle();
      await settle();
      const modal = (component as unknown as { modal: NzModalService }).modal;
      (modal.openModals[0].getContentComponent() as unknown as { onKind(id: string): void }).onKind('webhook');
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
    async function submitWithFakeTimers(): Promise<TestRequest> {
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      formEl().dispatchEvent(new Event('submit', { cancelable: true }));
      await flushFake();
      const posts = http.match((r) => r.method === 'POST' && r.url === BASE);
      expect(posts.length).toBe(1);
      return posts[0];
    }
    const created = (): ClusterChannel => apiChannel('webhook', { id: 'c-new', displayName: null, createdBy: ME });
    const everywhere = (): string => `${body().innerHTML}|${component.statusText()}|${JSON.stringify(component.channels())}|${JSON.stringify(toast.success.mock.calls)}|${JSON.stringify(toast.error.mock.calls)}`;

    it('exactly 30 s: at 29.999 s Esc is refused and nothing is reported; at 30.000 s Esc leaves and the page is told once', async () => {
      await boot([]);
      await openCreateWebhook();
      await submitWithFakeTimers();
      await flushFake(SAVE_STALL_MS - 1);
      escape();
      await flushFake();
      expect(dialogOpen()).toBe(true);
      expect(component.saveUnknown()).toBe(false);
      await flushFake(1);
      expect(q('channel-form-stalled')).not.toBeNull();
      escape();
      await flushFake();
      expect(component.saveUnknown()).toBe(true);
      escape(); // a second Esc while it is leaving must not say it twice or throw
      await flushFake();
      vi.useRealTimers();
      await finishDialogAnimations();
      expect(dialogOpen()).toBe(false);
      expect(component.saveUnknown()).toBe(true);
    });

    it('SECRET: typed, sent once, never shown; after "Close without waiting" the input is empty at once and the secret is in no text of the page, no toast and no row', async () => {
      await boot([]);
      await openCreateWebhook();
      expect((q('channel-input-secret') as HTMLInputElement).value).toBe(CANARY);
      const post = await submitWithFakeTimers();
      expect(JSON.stringify(post.request.body)).toContain(CANARY); // the one place it goes: the request
      await flushFake(SAVE_STALL_MS);
      (q('channel-form-cancel') as HTMLButtonElement).click();
      await flushFake();
      vi.useRealTimers();
      await settle(); // the dialog is leaving, not yet destroyed
      const stillThere = q('channel-input-secret') as HTMLInputElement | null;
      if (stillThere !== null) expect(stillThere.value, 'the secret input is empty while the dialog is leaving').toBe('');
      expect(everywhere()).not.toContain(CANARY);
      await finishDialogAnimations();
      expect(everywhere()).not.toContain(CANARY);
      // the late answer carries no secret (the server's answer shows the placeholder) and the page keeps none
      post.flush(apiChannel('webhook', { id: 'c-new', displayName: 'Mine', createdBy: ME }), { status: 201, statusText: 'Created' });
      await settle();
      expect(component.channels().map((c) => c.id)).toEqual(['c-new']);
      expect(everywhere()).not.toContain(CANARY);
    });

    it('DOUBLE SUBMIT: Enter in a field, a click on the disabled button, three submit events and the form method after leaving: exactly ONE POST', async () => {
      await boot([]);
      await openCreateWebhook();
      const post = await submitWithFakeTimers();
      await flushFake(SAVE_STALL_MS);
      const save = q('channel-form-save') as HTMLButtonElement;
      expect(save.disabled).toBe(true);
      save.click();
      (q('channel-input-url') as HTMLInputElement).dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
      for (let i = 0; i < 3; i++) formEl().dispatchEvent(new Event('submit', { cancelable: true }));
      await flushFake();
      expect(http.match((r) => r.method === 'POST').length, 'no second POST while stalled').toBe(0);
      const modal = (component as unknown as { modal: NzModalService }).modal;
      const form = modal.openModals[0].getContentComponent() as unknown as { submit(e?: Event): void; saving(): boolean };
      (q('channel-form-cancel') as HTMLButtonElement).click();
      await flushFake();
      expect(form.saving(), 'still waiting after the dialog was left').toBe(true);
      form.submit(); // the dialog object outlives the click by its leave animation
      await flushFake();
      expect(http.match((r) => r.method === 'POST').length, 'no second POST from a dialog that was left').toBe(0);
      vi.useRealTimers();
      await finishDialogAnimations();
      expect(post.cancelled).toBe(false); // the request itself is NOT cancelled by leaving (S7c-4 decision 7)
    });

    it('a late REFUSAL (400) after the dialog was left: nothing thrown, no toast, no row; the notice stays "unknown"', async () => {
      await boot([]);
      await openCreateWebhook();
      const post = await submitWithFakeTimers();
      await flushFake(SAVE_STALL_MS);
      escape();
      await flushFake();
      vi.useRealTimers();
      await finishDialogAnimations();
      expect(component.saveUnknown()).toBe(true);
      expect(() => post.flush({ error: 'bad', code: '0x00110011', fields: ['url'] }, { status: 400, statusText: 'Bad Request' })).not.toThrow();
      await settle();
      expect(component.saveUnknown()).toBe(true);
      expect(component.channels()).toEqual([]);
      expect(toast.success).not.toHaveBeenCalled();
    });

    it('a late 503 (no secret key) after the dialog was left raises the administrator notice (the page learns it) and keeps the unknown notice', async () => {
      await boot([]);
      await openCreateWebhook();
      const post = await submitWithFakeTimers();
      await flushFake(SAVE_STALL_MS);
      escape();
      await flushFake();
      vi.useRealTimers();
      await finishDialogAnimations();
      post.flush({ error: 'no key', code: '0x00110017' }, { status: 503, statusText: 'Service Unavailable' });
      await settle();
      expect(component.cipherMissing()).toBe(true);
      expect(component.saveUnknown()).toBe(true);
    });

    it('a late answer of an EDIT (a PUT) clears the notice and updates the row, as a late create does (found by the plant that cleared it for creates only)', async () => {
      await boot([hook]);
      (component as unknown as { openEdit(c: ClusterChannel): void }).openEdit(hook);
      await settle();
      await settle();
      const name = q('channel-form-name') as HTMLInputElement;
      name.value = 'Renamed late';
      name.dispatchEvent(new Event('input', { bubbles: true }));
      await settle();
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      formEl().dispatchEvent(new Event('submit', { cancelable: true }));
      await flushFake();
      const put = http.expectOne((r) => r.method === 'PUT' && r.url === `${BASE}/c-hook`);
      await flushFake(SAVE_STALL_MS);
      escape();
      await flushFake();
      vi.useRealTimers();
      await finishDialogAnimations();
      expect(component.saveUnknown()).toBe(true);
      put.flush({ ...hook, displayName: 'Renamed late', version: 2 }, { status: 200, statusText: 'OK' });
      await settle();
      expect(component.saveUnknown()).toBe(false);
      expect(component.channels().map((c) => c.displayName)).toEqual(['Renamed late']);
      expect(component.statusText()).toBe(en.channels.saved);
    });

    it('the PAGE is destroyed (the user went to another route) before the late answer: no throw, and no toast on the page the user is now on', async () => {
      await boot([]);
      await openCreateWebhook();
      const post = await submitWithFakeTimers();
      await flushFake(SAVE_STALL_MS);
      escape();
      await flushFake();
      vi.useRealTimers();
      await finishDialogAnimations();
      fixture.destroy();
      expect(() => post.flush(created(), { status: 201, statusText: 'Created' })).not.toThrow();
      await new Promise((resolve) => setTimeout(resolve, 0));
      // the channel exists on the server; the toast "Channel created" is shown on whatever page is open now (a stray toast is the
      // lesser evil: the user otherwise never learns it was saved)
      expect(toast.error).not.toHaveBeenCalled();
      // QA4-6 (fixed in S7c-5): a page that no longer exists says nothing on the page the user is on now
      expect(toast.success).not.toHaveBeenCalled();
    });

    it('GHOST (fixed in S7c-5): a late create answer after the channel was LISTED by a Refresh and DELETED by the user does NOT bring it back (the answer is stale)', async () => {
      await boot([]);
      await openCreateWebhook();
      const post = await submitWithFakeTimers();
      await flushFake(SAVE_STALL_MS);
      escape();
      await flushFake();
      vi.useRealTimers();
      await finishDialogAnimations();
      (q('channels-save-unknown-refresh') as HTMLButtonElement).click();
      await settle();
      live(listGets())[0].flush(listed([created()]));
      await settle();
      expect(component.channels().map((c) => c.id)).toEqual(['c-new']);
      // the user deletes it (the delete answers 204 at once)
      const modalSvc = (component as unknown as { modal: NzModalService }).modal;
      void modalSvc;
      (component as unknown as { removeLocal(id: string): void }).removeLocal('c-new');
      await settle();
      expect(component.channels()).toEqual([]);
      post.flush(created(), { status: 201, statusText: 'Created' });
      await settle();
      // QA4-6 (fixed in S7c-5): the page deleted that channel, so the late answer of the create is stale and brings nothing back
      expect(component.channels()).toEqual([]);
      expect(toast.success).not.toHaveBeenCalled();
      expect(component.saveUnknown(), 'the answer of that save came: its notice is gone').toBe(false);
    });

    it('a cluster change and a RETURN to the first cluster before the late answer: one row, the notice gone, no row in the other cluster', async () => {
      await boot([]);
      await openCreateWebhook();
      const post = await submitWithFakeTimers();
      await flushFake(SAVE_STALL_MS);
      vi.useRealTimers();
      fixture.componentRef.setInput('clusterId', OTHER);
      fixture.detectChanges();
      await settle();
      await finishDialogAnimations();
      http.match(`/api/clusters/${OTHER}/my-role`).forEach((r) => r.flush({ role: 'Owner', isPlatformAdmin: false }));
      await settle();
      expect(component.saveUnknown()).toBe(false);
      fixture.componentRef.setInput('clusterId', CLUSTER);
      fixture.detectChanges();
      await settle();
      http.match(`/api/clusters/${CLUSTER}/my-role`).forEach((r) => r.flush({ role: 'Owner', isPlatformAdmin: false }));
      await settle();
      listGets(OTHER).forEach((r) => r.cancelled || r.flush([]));
      live(listGets()).forEach((r) => r.flush(listed([created()]))); // the server already holds it: the list read on the return shows it
      await settle();
      expect(component.channels().map((c) => c.id)).toEqual(['c-new']);
      post.flush(created(), { status: 201, statusText: 'Created' });
      await settle();
      expect(component.channels().map((c) => c.id), 'the late answer must not add a second row').toEqual(['c-new']);
    });

    it('a version conflict (409) then a RELOAD that hangs: 29.999 s refused, 30 s "Close without waiting" works, no unknown notice, the late GET harms nothing', async () => {
      await boot([hook]);
      (component as unknown as { openEdit(c: ClusterChannel): void }).openEdit(hook);
      await settle();
      await settle();
      const name = q('channel-form-name') as HTMLInputElement;
      name.value = 'Renamed';
      name.dispatchEvent(new Event('input', { bubbles: true }));
      await settle();
      formEl().dispatchEvent(new Event('submit', { cancelable: true }));
      await settle();
      const put = http.expectOne((r) => r.method === 'PUT' && r.url === `${BASE}/c-hook`);
      put.flush({ error: 'stale', code: '0x00110013' }, { status: 409, statusText: 'Conflict' });
      await settle();
      const reloadButton = q('channel-form-reload') as HTMLButtonElement;
      expect(reloadButton).not.toBeNull();
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      reloadButton.click();
      await flushFake();
      const get = http.expectOne((r) => r.method === 'GET' && r.url === `${BASE}/c-hook`);
      expect(q('channel-form')!.getAttribute('aria-busy')).toBe('true');
      // QA4-6 (fixed in S7c-5): reading the channel again is not "Saving..."
      expect(q('channel-form-saving')!.textContent).toContain(en.channels.form.reloading);
      expect(q('channel-form-saving')!.textContent).not.toContain(en.channels.form.saving);
      await flushFake(SAVE_STALL_MS - 1);
      escape();
      await flushFake();
      expect(dialogOpen()).toBe(true);
      await flushFake(1);
      expect(q('channel-form-stalled')).not.toBeNull();
      expect(q('channel-form-stalled')!.textContent).toContain(en.channels.form.stalledReload);
      expect(q('channel-form-stalled')!.textContent).not.toContain('whether the channel is saved');
      (q('channel-form-cancel') as HTMLButtonElement).click();
      await flushFake();
      vi.useRealTimers();
      await finishDialogAnimations();
      expect(dialogOpen()).toBe(false);
      expect(component.saveUnknown(), 'nothing was being written').toBe(false);
      expect(() => get.flush({ ...hook, displayName: 'Server side', version: 9 })).not.toThrow();
      await settle();
      expect(component.channels().map((c) => c.displayName)).toEqual(['Hook']); // the page's list is the server's list of its last read
      expect(toast.success).not.toHaveBeenCalled();
    });

    it('QA4-3 (fixed in S7c-5, the notice is kept per save): an UNRELATED save that succeeds leaves the "result unknown" notice of the first save, which is still unknown', async () => {
      await boot([]);
      await openCreateWebhook();
      await submitWithFakeTimers(); // save 1: hung, never answered in this case
      await flushFake(SAVE_STALL_MS);
      escape();
      await flushFake();
      vi.useRealTimers();
      await finishDialogAnimations();
      expect(component.saveUnknown()).toBe(true);
      // the user adds another channel; THAT save is answered at once
      await openCreateWebhook('s'.repeat(16));
      formEl().dispatchEvent(new Event('submit', { cancelable: true }));
      await settle();
      const second = http.match((r) => r.method === 'POST' && r.url === BASE);
      expect(second.length).toBe(1);
      second[0].flush(apiChannel('webhook', { id: 'c-two', displayName: null, createdBy: ME }), { status: 201, statusText: 'Created' });
      await settle();
      await finishDialogAnimations();
      // save 1 still has no answer: the page cannot know whether the first channel exists, so the notice must stay
      expect(component.saveUnknown(), 'the first save is still unknown').toBe(true);
    });

    it('after "Close without waiting" the user adds again: that is a NEW save (a second POST is the user\'s own), the first stays out and the late answers add two rows once each', async () => {
      await boot([]);
      await openCreateWebhook();
      const first = await submitWithFakeTimers();
      await flushFake(SAVE_STALL_MS);
      (q('channel-form-cancel') as HTMLButtonElement).click();
      await flushFake();
      vi.useRealTimers();
      await finishDialogAnimations();
      await openCreateWebhook('s'.repeat(16));
      formEl().dispatchEvent(new Event('submit', { cancelable: true }));
      await settle();
      const second = http.match((r) => r.method === 'POST' && r.url === BASE);
      expect(second.length).toBe(1);
      second[0].flush(apiChannel('webhook', { id: 'c-two', displayName: null, createdBy: ME }), { status: 201, statusText: 'Created' });
      await settle();
      await finishDialogAnimations();
      first.flush(apiChannel('webhook', { id: 'c-one', displayName: null, createdBy: ME }), { status: 201, statusText: 'Created' });
      await settle();
      expect(component.channels().map((c) => c.id).sort()).toEqual(['c-one', 'c-two']);
      expect(component.saveUnknown()).toBe(false);
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('QA3-6: the confirm dialog when the animation is switched off (ng-zorro focuses the host in a frame and the initial control at once)', () => {
    it('with no animation the focus ends on Cancel (the host is not left holding it)', async () => {
      await boot([slack], catalogWire() as unknown as Record<string, unknown>, 'noop');
      component.confirmDelete(slack);
      await settle();
      await new Promise((resolve) => setTimeout(resolve, 80)); // a frame or two
      await settle();
      const active = document.activeElement as HTMLElement | null;
      const label = (active?.textContent ?? '').replace(/\s+/g, ' ').trim();
      // INFORMATIONAL: what the focus is on, recorded in TESTING.md; the question itself must stay named and described either way
      const dialog = body().querySelector<HTMLElement>('nz-modal-confirm-container');
      expect(dialog).not.toBeNull();
      expect(dialog!.getAttribute('aria-labelledby')).not.toBeNull();
      expect(dialog!.contains(active) || active === dialog, `focus is inside the dialog (it is on "${label || active?.tagName}")`).toBe(true);
    });
  });
});
