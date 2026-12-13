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
import { apiChannel, catalogKind, catalogWire, validValue } from './testing/channel-fixtures.testing';
import en from '../../../../public/assets/i18n/en.json';

/**
 * VEZHA-208 S7c-4: the three page-level fixes that only the REAL dialogs (NzModalService in the document's overlay, the real
 * form and page, HTTP by HttpTestingController) can show.
 *
 * QA3-6 (a11y): the confirm dialogs (delete, the incident question, the cautious question for an unknown kind) are
 * `aria-modal`, named by their title, described by their content, and open with the focus on Cancel (the safe answer),
 * not on the close button. Read from the DOM the way an accessibility tree is: role, aria-modal, the name and description
 * the references resolve to, and `document.activeElement`.
 * QA3-7 (UX): a save in flight says so (busy button, a status text, aria-busy); after `SAVE_STALL_MS` without an answer the
 * dialog may be closed, says the result is unknown and the page asks for a Refresh. Fake timers drive the 30 s.
 * QA3-3 (the catalog re-reads) is in `channels-qa3.spec.ts`; the quiet-versus-loud cases of the same switchMap are here.
 *
 * Planted failures (each turns a case red): `nzAutofocus` dropped from a confirm; `labelConfirmDialog` dropped from one of the
 * two (the delete or the test confirm); the stall timer never set, set to a different time, or not cleared; `mayClose` always
 * false (the trap) or always true (the QA-8 guard gone); the unknown notice not raised on a close during a save, raised on a
 * close with nothing in flight or for another cluster; the Refresh not clearing it; the busy button, the status text or
 * `aria-busy` dropped; a loud catalog read cancelled by a quiet one.
 */
describe('NotificationChannelsComponent: accessible confirms, the save in flight, the hung save (VEZHA-208 S7c-4)', () => {
  const CLUSTER = 'cluster-1';
  const OTHER = 'cluster-2';
  const ME = 'user-1';
  const BASE = `/api/clusters/${CLUSTER}/notification-channels`;
  const CATALOG_URL = `/api/clusters/${CLUSTER}/notification-channel-kinds`;
  const HISTORY_URL = `/api/clusters/${CLUSTER}/notification-deliveries`;

  const slack = apiChannel('slack', { id: 'c-slack', displayName: 'Slack ops', createdBy: ME });
  const pagerduty = apiChannel('pagerduty', { id: 'c-pd', displayName: 'On call', createdBy: ME });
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

  async function boot(channels: ClusterChannel[], catalog: Record<string, unknown> | 'failing' = catalogWire() as unknown as Record<string, unknown>): Promise<void> {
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
    fixture.componentRef.setInput('clusterId', CLUSTER);
    fixture.detectChanges();
    http.expectOne(`/api/clusters/${CLUSTER}/my-role`).flush({ role: 'Owner', isPlatformAdmin: false });
    await settle();
    http.expectOne(BASE).flush(listed(channels));
    if (catalog === 'failing') http.expectOne(CATALOG_URL).flush({ error: 'x' }, { status: 503, statusText: 'Unavailable' });
    else http.expectOne(CATALOG_URL).flush(catalog);
    http.match(`/api/clusters/${CLUSTER}/members`).forEach((r) => r.flush([]));
    answerHistory();
    await settle();
  }

  function answerHistory(): void {
    http
      .match((r) => r.url === HISTORY_URL)
      .filter((r) => !r.cancelled)
      .forEach((r) => r.flush([]));
  }

  /** jsdom plays no CSS animation: end the enter and leave animations so the dialog settles (focus trap) or is destroyed. */
  async function finishDialogAnimations(): Promise<void> {
    // ng-zorro moves the focus to the dialog's host in the first animation frame and to the initial control at the END of
    // the enter animation (a real browser's order, 300 ms apart): let the frame pass before the animation is ended
    await new Promise((resolve) => setTimeout(resolve, 60));
    for (const dialog of Array.from(document.body.querySelectorAll('.ant-modal'))) dialog.dispatchEvent(new Event('animationend'));
    await settle();
  }

  const body = (): HTMLElement => document.body;
  const q = (testId: string): HTMLElement | null => body().querySelector(`[data-testid="${testId}"]`);
  const dialogOpen = (): boolean => body().querySelector('app-channel-form') !== null;
  const confirmDialog = (): HTMLElement | null => body().querySelector<HTMLElement>('nz-modal-confirm-container');
  const live = (rs: TestRequest[]): TestRequest[] => rs.filter((r) => !r.cancelled);

  /** What an accessibility tree says of a dialog: its role, whether it is modal, its name and description (the references resolved). */
  function accessibleDialog(el: HTMLElement): { role: string | null; modal: string | null; name: string; description: string; focused: string } {
    const text = (ids: string | null): string =>
      (ids ?? '')
        .split(/\s+/)
        .filter((id) => id !== '')
        .map((id) => document.getElementById(id)?.textContent?.replace(/\s+/g, ' ').trim() ?? '')
        .join(' ');
    const active = document.activeElement as HTMLElement | null;
    return {
      role: el.getAttribute('role'),
      modal: el.getAttribute('aria-modal'),
      name: el.getAttribute('aria-label') ?? text(el.getAttribute('aria-labelledby')),
      description: text(el.getAttribute('aria-describedby')),
      focused: active === null ? '' : (active.getAttribute('aria-label') ?? active.textContent ?? '').replace(/\s+/g, ' ').trim(),
    };
  }

  const escape = (): void => {
    body().querySelector('.ant-modal-wrap')?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', keyCode: 27, bubbles: true }));
  };

  // jsdom has no layout, so every element has no size and the CDK focus trap (which ng-zorro's dialog uses to put the focus on
  // its initial control) finds nothing focusable: give every element a size for these specs, as a browser would
  const layout = ['offsetWidth', 'offsetHeight'] as const;
  const saved = layout.map((name) => Object.getOwnPropertyDescriptor(HTMLElement.prototype, name));
  beforeEach(() => {
    for (const name of layout) Object.defineProperty(HTMLElement.prototype, name, { configurable: true, get: () => 10 });
  });

  afterEach(() => {
    layout.forEach((name, i) => {
      if (saved[i]) Object.defineProperty(HTMLElement.prototype, name, saved[i]!);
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
  describe('QA3-6: the confirm dialogs are named, described, modal and open on the safe answer', () => {
    it('DELETE: role dialog, aria-modal, named "Delete channel", described by the question, focus on Cancel (not on Close)', async () => {
      await boot([slack]);
      component.confirmDelete(slack);
      await settle();
      await finishDialogAnimations();
      const dialog = confirmDialog()!;
      expect(dialog).not.toBeNull();
      const tree = accessibleDialog(dialog);
      expect(tree.role).toBe('dialog');
      expect(tree.modal).toBe('true');
      expect(tree.name).toBe(en.channels.delete.title);
      expect(tree.description).toContain('Slack ops'); // the question names the channel
      expect(tree.focused).toBe('Cancel');
      expect(document.activeElement).not.toBe(body().querySelector('.ant-modal-close'));
    });

    it('DELETE, keyboard only: Enter on the focused control (Cancel) closes the dialog and deletes nothing', async () => {
      await boot([slack]);
      component.confirmDelete(slack);
      await settle();
      await finishDialogAnimations();
      (document.activeElement as HTMLButtonElement).click(); // Enter on a button is a click
      await settle();
      await finishDialogAnimations();
      expect(confirmDialog()).toBeNull();
      expect(http.match((r) => r.method === 'DELETE').length).toBe(0);
      expect(component.channels().map((c) => c.id)).toEqual(['c-slack']);
    });

    it('DELETE, keyboard only: Esc closes it and deletes nothing', async () => {
      await boot([slack]);
      component.confirmDelete(slack);
      await settle();
      await finishDialogAnimations();
      escape();
      await settle();
      await finishDialogAnimations();
      expect(confirmDialog()).toBeNull();
      expect(http.match((r) => r.method === 'DELETE').length).toBe(0);
    });

    it('INCIDENT question (PagerDuty): modal, named by the question, described by the warning, focus on Cancel; Cancel sends nothing', async () => {
      await boot([pagerduty]);
      component.requestTest(pagerduty);
      await settle();
      await finishDialogAnimations();
      const dialog = confirmDialog()!;
      const tree = accessibleDialog(dialog);
      expect(tree.role).toBe('dialog');
      expect(tree.modal).toBe('true');
      expect(tree.name).toBe('Test PagerDuty?');
      expect(tree.description).toContain('real incident');
      expect(tree.focused).toBe('Cancel');
      (document.activeElement as HTMLButtonElement).click();
      await settle();
      await finishDialogAnimations();
      expect(http.match(`${BASE}/c-pd/test`).length).toBe(0);
    });

    it('INCIDENT question: Tab order inside is Close, Cancel, Send test; the OK button is the only one that sends', async () => {
      await boot([pagerduty]);
      component.requestTest(pagerduty);
      await settle();
      await finishDialogAnimations();
      const controls = Array.from(confirmDialog()!.querySelectorAll<HTMLButtonElement>('button')).map((b) => (b.getAttribute('aria-label') ?? b.textContent ?? '').trim());
      expect(controls).toEqual(['Close', 'Cancel', en.channels.test.send]);
      expect(http.match(`${BASE}/c-pd/test`).length).toBe(0);
    });

    it('CAUTIOUS question (a kind the page cannot judge, the catalog failed): modal, named, described, naming the kind; focus on Cancel', async () => {
      await boot([pagerduty], 'failing');
      component.requestTest(pagerduty);
      await settle();
      await finishDialogAnimations();
      const tree = accessibleDialog(confirmDialog()!);
      expect(tree.modal).toBe('true');
      expect(tree.name).toBe(en.channels.test.unknownTitle);
      expect(tree.description).toContain('pagerduty');
      expect(tree.focused).toBe('Cancel');
    });

    it('the create dialog keeps its own label and aria-modal (nothing of the confirm wiring leaked into it)', async () => {
      await boot([slack]);
      (q('channels-add') as HTMLButtonElement).click();
      await settle();
      await finishDialogAnimations();
      const dialog = body().querySelector<HTMLElement>('nz-modal-container')!;
      expect(dialog.getAttribute('aria-modal')).toBe('true');
      expect(dialog.getAttribute('aria-label')).toBe(en.channels.form.createTitle);
      expect(dialog.getAttribute('aria-labelledby')).toBeNull();
    });

    it('a second confirm after the first was closed is wired too (the ids are fresh, no reference to the first dialog)', async () => {
      await boot([slack, pagerduty]);
      component.confirmDelete(slack);
      await settle();
      await finishDialogAnimations();
      const first = accessibleDialog(confirmDialog()!);
      escape();
      await settle();
      await finishDialogAnimations();
      component.requestTest(pagerduty);
      await settle();
      await finishDialogAnimations();
      const second = accessibleDialog(confirmDialog()!);
      expect(second.name).not.toBe(first.name);
      expect(second.name).not.toBe('');
      expect(second.description).not.toBe('');
      expect(second.focused).toBe('Cancel');
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('QA3-7: a save in flight says so, and a hung save does not trap the user', () => {
    async function openCreateWebhook(): Promise<void> {
      (q('channels-add') as HTMLButtonElement).click();
      await settle();
      await settle();
      const modal = (component as unknown as { modal: NzModalService }).modal;
      (modal.openModals[0].getContentComponent() as unknown as { onKind(id: string): void }).onKind('webhook');
      await settle();
      const url = q('channel-input-url') as HTMLInputElement;
      url.value = validValue(catalogKind('webhook')!, 'url');
      url.dispatchEvent(new Event('input', { bubbles: true }));
      await settle();
    }

    /** Submits with the timers faked (only setTimeout and clearTimeout: the stall timer is the one under test). */
    async function submitWithFakeTimers(): Promise<TestRequest> {
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      (body().querySelector('form[data-testid="channel-form"]') as HTMLFormElement).dispatchEvent(new Event('submit', { cancelable: true }));
      await flushFake();
      const posts = http.match((r) => r.method === 'POST' && r.url === BASE);
      expect(posts.length).toBe(1);
      return posts[0];
    }

    /** One change-detection round with the clock faked (the helpers above wait on real timers, which a fake clock would hold back). */
    async function flushFake(ms = 0): Promise<void> {
      await vi.advanceTimersByTimeAsync(ms);
      fixture.detectChanges();
      await Promise.resolve();
      fixture.detectChanges();
    }

    const created = (): ClusterChannel => apiChannel('webhook', { id: 'c-new', displayName: null, createdBy: ME });
    const text = (testId: string): string => (q(testId)?.textContent ?? '').replace(/\s+/g, ' ').trim();

    it('while the save is in flight: the button is busy and off, aria-busy is set, the status region says "Saving...", Cancel is off', async () => {
      await boot([]);
      await openCreateWebhook();
      expect(q('channel-form')!.getAttribute('aria-busy')).toBeNull();
      expect(text('channel-form-status')).toBe('');
      const post = await submitWithFakeTimers();
      const save = q('channel-form-save') as HTMLButtonElement;
      expect(save.disabled).toBe(true);
      expect(save.classList.contains('ant-btn-loading')).toBe(true);
      expect(q('channel-form')!.getAttribute('aria-busy')).toBe('true');
      expect(text('channel-form-status')).toBe(en.channels.form.saving);
      expect(q('channel-form-status')!.getAttribute('role')).toBe('status');
      expect((q('channel-form-cancel') as HTMLButtonElement).disabled).toBe(true);
      expect(q('channel-form-stalled')).toBeNull();
      vi.useRealTimers();
      post.flush(created(), { status: 201, statusText: 'Created' });
      await settle();
    });

    it('29.999 s without an answer: still busy, Esc and Cancel still refused; at 30 s the dialog says it is taking long and may be closed', async () => {
      expect(SAVE_STALL_MS).toBe(30_000);
      await boot([]);
      await openCreateWebhook();
      const post = await submitWithFakeTimers();
      await flushFake(SAVE_STALL_MS - 1);
      expect(q('channel-form-stalled')).toBeNull();
      expect(text('channel-form-status')).toBe(en.channels.form.saving);
      escape();
      await flushFake();
      expect(dialogOpen(), 'Esc one millisecond before the stall').toBe(true);
      expect((q('channel-form-cancel') as HTMLButtonElement).disabled).toBe(true);
      await flushFake(1);
      expect(text('channel-form-stalled')).toBe(en.channels.form.stalled);
      expect(q('channel-form-saving')).toBeNull();
      const cancel = q('channel-form-cancel') as HTMLButtonElement;
      expect(cancel.disabled).toBe(false);
      expect(cancel.textContent!.trim()).toBe(en.channels.form.closeAnyway);
      expect((q('channel-form-save') as HTMLButtonElement).disabled).toBe(true); // a second save is not offered
      expect(http.match((r) => r.method === 'POST').length).toBe(0); // and none was sent
      vi.useRealTimers();
      post.flush(created(), { status: 201, statusText: 'Created' });
      await settle();
    });

    it('after the stall Esc closes the dialog; the page says the result is UNKNOWN and offers Refresh; Refresh reads the list and clears it', async () => {
      await boot([]);
      await openCreateWebhook();
      const post = await submitWithFakeTimers();
      await flushFake(SAVE_STALL_MS);
      expect(q('channels-save-unknown')).toBeNull(); // not before the dialog is left
      escape();
      await flushFake();
      vi.useRealTimers();
      await finishDialogAnimations();
      expect(dialogOpen()).toBe(false);
      const notice = q('channels-save-unknown')!;
      expect(notice).not.toBeNull();
      expect(notice.getAttribute('role')).toBe('alert');
      expect(notice.textContent).toContain(en.channels.saveUnknown.title);
      expect(notice.textContent).toContain(en.channels.saveUnknown.body);
      expect(component.statusText()).toBe(en.channels.saveUnknown.title);
      expect(component.channels()).toEqual([]); // nothing was added on a guess
      (q('channels-save-unknown-refresh') as HTMLButtonElement).click();
      await settle();
      expect(q('channels-save-unknown')).toBeNull();
      const reads = http.match((r) => r.method === 'GET' && r.url === BASE);
      expect(live(reads).length).toBe(1);
      live(reads)[0].flush(listed([created()]));
      await settle();
      expect(component.channels().map((c) => c.id)).toEqual(['c-new']);
      void post;
    });

    it('the answer arrives DURING the leave animation (the browser pass hit this): the channel is listed, the notice is gone, the toast is shown, no second close', async () => {
      await boot([]);
      await openCreateWebhook();
      const post = await submitWithFakeTimers();
      await flushFake(SAVE_STALL_MS);
      escape();
      await flushFake();
      expect(component.saveUnknown(), 'told at the moment of leaving').toBe(true);
      post.flush(created(), { status: 201, statusText: 'Created' }); // before the dialog is destroyed
      await flushFake();
      vi.useRealTimers();
      await finishDialogAnimations();
      expect(dialogOpen()).toBe(false);
      expect(component.saveUnknown()).toBe(false);
      expect(q('channels-save-unknown')).toBeNull();
      expect(component.channels().map((c) => c.id)).toEqual(['c-new']);
      expect(component.statusText()).toBe(en.channels.created);
    });

    it('the answer arrives AFTER the dialog is gone and after a Refresh that already listed the channel: one row, not two, the notice gone', async () => {
      await boot([]);
      await openCreateWebhook();
      const post = await submitWithFakeTimers();
      await flushFake(SAVE_STALL_MS);
      escape();
      await flushFake();
      vi.useRealTimers();
      await finishDialogAnimations();
      expect(q('channels-save-unknown')).not.toBeNull();
      (q('channels-save-unknown-refresh') as HTMLButtonElement).click();
      await settle();
      live(http.match((r) => r.method === 'GET' && r.url === BASE))[0].flush(listed([created()]));
      await settle();
      expect(component.channels().map((c) => c.id)).toEqual(['c-new']);
      post.flush(created(), { status: 201, statusText: 'Created' });
      await settle();
      expect(component.channels().map((c) => c.id)).toEqual(['c-new']);
      expect(component.saveUnknown()).toBe(false);
    });

    it('the answer arrives after the dialog is gone and nobody refreshed: the channel is added and the notice goes', async () => {
      await boot([]);
      await openCreateWebhook();
      const post = await submitWithFakeTimers();
      await flushFake(SAVE_STALL_MS);
      escape();
      await flushFake();
      vi.useRealTimers();
      await finishDialogAnimations();
      expect(component.saveUnknown()).toBe(true);
      post.flush(created(), { status: 201, statusText: 'Created' });
      await settle();
      expect(component.channels().map((c) => c.id)).toEqual(['c-new']);
      expect(component.saveUnknown()).toBe(false);
      expect(q('channels-save-unknown')).toBeNull();
    });

    it('the answer arrives after the dialog was left AND the page moved to ANOTHER cluster: nothing is added to the new cluster, no toast, no notice', async () => {
      await boot([]);
      await openCreateWebhook();
      const post = await submitWithFakeTimers();
      await flushFake(SAVE_STALL_MS);
      escape();
      await flushFake();
      vi.useRealTimers();
      await finishDialogAnimations();
      fixture.componentRef.setInput('clusterId', OTHER);
      fixture.detectChanges();
      await settle();
      http.expectOne(`/api/clusters/${OTHER}/my-role`).flush({ role: 'Owner', isPlatformAdmin: false });
      await settle();
      http.match((r) => r.url === `/api/clusters/${OTHER}/notification-channels`).forEach((r) => r.flush([]));
      http.match(`/api/clusters/${OTHER}/notification-channel-kinds`).forEach((r) => r.flush(catalogWire()));
      http.match(`/api/clusters/${OTHER}/members`).forEach((r) => r.flush([]));
      await settle();
      post.flush(created(), { status: 201, statusText: 'Created' }); // the old cluster's create finishes
      await settle();
      expect(component.channels()).toEqual([]);
      expect(toast.success).not.toHaveBeenCalled();
      expect(component.saveUnknown()).toBe(false);
    });

    it('the Refresh of the notice (keyboard: focus, Enter) hands the focus to Add: the button that had it is removed with the notice', async () => {
      await boot([]);
      await openCreateWebhook();
      await submitWithFakeTimers();
      await flushFake(SAVE_STALL_MS);
      escape();
      await flushFake();
      vi.useRealTimers();
      await finishDialogAnimations();
      const refresh = q('channels-save-unknown-refresh') as HTMLButtonElement;
      refresh.focus();
      expect(document.activeElement).toBe(refresh);
      refresh.click(); // Enter on a button is a click
      await settle();
      expect(q('channels-save-unknown')).toBeNull();
      expect(document.activeElement).toBe(q('channels-add'));
    });

    it('after the stall the "Close without waiting" button does the same as Esc', async () => {
      await boot([]);
      await openCreateWebhook();
      await submitWithFakeTimers();
      await flushFake(SAVE_STALL_MS);
      (q('channel-form-cancel') as HTMLButtonElement).click();
      await flushFake();
      vi.useRealTimers();
      await finishDialogAnimations();
      expect(dialogOpen()).toBe(false);
      expect(q('channels-save-unknown')).not.toBeNull();
    });

    it('after the stall the x of the dialog closes it too (it goes through the same question)', async () => {
      await boot([]);
      await openCreateWebhook();
      await submitWithFakeTimers();
      await flushFake(SAVE_STALL_MS);
      (body().querySelector('.ant-modal-close') as HTMLButtonElement).click();
      await flushFake();
      vi.useRealTimers();
      await finishDialogAnimations();
      expect(dialogOpen()).toBe(false);
      expect(q('channels-save-unknown')).not.toBeNull();
    });

    it('a save that answers BEFORE the stall closes the dialog as before: no notice, the timer is gone (a minute later nothing happens)', async () => {
      await boot([]);
      await openCreateWebhook();
      const post = await submitWithFakeTimers();
      await flushFake(10_000);
      post.flush(created(), { status: 201, statusText: 'Created' });
      await flushFake();
      await flushFake(SAVE_STALL_MS * 2); // the stall timer was cleared with the answer: a minute later nothing has moved
      vi.useRealTimers();
      await finishDialogAnimations();
      expect(dialogOpen()).toBe(false);
      expect(q('channels-save-unknown')).toBeNull();
      expect(component.saveUnknown()).toBe(false);
      expect(component.channels().map((c) => c.id)).toEqual(['c-new']);
      expect(component.statusText()).toBe(en.channels.created);
    });

    it('a stalled save that answers while the dialog is still open completes normally: closed with the channel, no notice', async () => {
      await boot([]);
      await openCreateWebhook();
      const post = await submitWithFakeTimers();
      await flushFake(SAVE_STALL_MS + 5000);
      expect(q('channel-form-stalled')).not.toBeNull();
      post.flush(created(), { status: 201, statusText: 'Created' });
      await flushFake();
      vi.useRealTimers();
      await finishDialogAnimations();
      expect(dialogOpen()).toBe(false);
      expect(q('channels-save-unknown')).toBeNull();
      expect(component.channels().map((c) => c.id)).toEqual(['c-new']);
    });

    it('a save REFUSED before the stall frees the dialog at once: not busy, not stalled, Cancel says Cancel, the timer is gone', async () => {
      await boot([]);
      await openCreateWebhook();
      const post = await submitWithFakeTimers();
      await flushFake(5000);
      post.flush({ error: 'x' }, { status: 400, statusText: 'Bad Request' });
      await flushFake();
      expect(dialogOpen()).toBe(true);
      expect((q('channel-form-save') as HTMLButtonElement).classList.contains('ant-btn-loading')).toBe(false);
      expect(q('channel-form')!.getAttribute('aria-busy')).toBeNull();
      expect(q('channel-form-saving')).toBeNull();
      expect(text('channel-form-cancel')).toBe(en.common.cancel);
      await flushFake(SAVE_STALL_MS * 2);
      expect(q('channel-form-stalled')).toBeNull(); // the timer was cleared with the answer
    });

    it('closing with NOTHING in flight raises no notice (Esc on an untouched dialog)', async () => {
      await boot([]);
      await openCreateWebhook();
      escape();
      await settle();
      await finishDialogAnimations();
      expect(dialogOpen()).toBe(false);
      expect(q('channels-save-unknown')).toBeNull();
    });

    it('a cluster change while the save is stalled closes the dialog and raises no notice for the NEW cluster', async () => {
      await boot([]);
      await openCreateWebhook();
      const post = await submitWithFakeTimers();
      await flushFake(SAVE_STALL_MS);
      vi.useRealTimers();
      fixture.componentRef.setInput('clusterId', OTHER);
      fixture.detectChanges();
      await settle();
      await finishDialogAnimations();
      expect(dialogOpen()).toBe(false);
      expect(component.saveUnknown()).toBe(false);
      expect(q('channels-save-unknown')).toBeNull();
      void post;
    });

    it('a notice that is up goes with a cluster change (the other cluster has nothing unknown)', async () => {
      await boot([]);
      component.unknownSaves.set(new Set([7])); // one save of the first cluster is unknown (S7c-5: the notice is kept per save)
      expect(component.saveUnknown()).toBe(true);
      fixture.componentRef.setInput('clusterId', OTHER);
      fixture.detectChanges();
      await settle();
      expect(component.saveUnknown()).toBe(false);
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('QA3-3: loud and quiet catalog reads share one sequence', () => {
    const catalogGets = (): TestRequest[] => http.match((r) => r.method === 'GET' && r.url === CATALOG_URL);

    it('a LOUD read (the retry button) that is out stays loud when Refresh asks quietly: its failure is shown, the state does not stay "loading"', async () => {
      await boot([slack], 'failing');
      expect(component.catalogState()).toBe('failed');
      component.cipherMissing.set(true); // the notice is up, so Refresh re-reads the catalog quietly
      component.loadCatalog(); // the retry button: loud
      expect(component.catalogState()).toBe('loading');
      component.loadChannels(); // Refresh: would ask quietly
      await settle();
      const reads = catalogGets();
      expect(reads.length).toBe(2);
      expect(live(reads).length).toBe(1);
      live(reads)[0].flush({ error: 'x' }, { status: 503, statusText: 'Unavailable' });
      await settle();
      expect(component.catalogState()).toBe('failed'); // not stuck at loading
      expect(q('channels-catalog-failed')).not.toBeNull();
    });

    it('a QUIET re-read that fails changes nothing: the catalog stays, the state stays ready', async () => {
      await boot([slack]);
      component.cipherMissing.set(true);
      component.loadChannels();
      await settle();
      live(catalogGets())[0].flush({ error: 'x' }, { status: 503, statusText: 'Unavailable' });
      await settle();
      expect(component.catalogState()).toBe('ready');
      expect(component.catalog()).not.toBeNull();
      expect(q('channels-catalog-failed')).toBeNull();
    });

    it('a loud read asked while a quiet one is out cancels it and answers for itself (the retry is not swallowed)', async () => {
      await boot([slack], 'failing');
      component.cipherMissing.set(true);
      component.loadChannels(); // quiet re-read
      component.loadCatalog(); // the retry button
      await settle();
      const reads = catalogGets();
      expect(live(reads).length).toBe(1);
      live(reads)[0].flush(catalogWire());
      await settle();
      expect(component.catalogState()).toBe('ready');
      expect(component.catalog()).not.toBeNull();
    });

    it('an answer for the OLD cluster never arrives after a cluster change: the read is cancelled with the rest', async () => {
      await boot([slack]);
      component.cipherMissing.set(true);
      component.loadChannels();
      await settle();
      const old = live(catalogGets());
      expect(old.length).toBe(1);
      fixture.componentRef.setInput('clusterId', OTHER);
      fixture.detectChanges();
      await settle();
      expect(old[0].cancelled).toBe(true);
      expect(component.catalog()).toBeNull();
    });
  });
});
