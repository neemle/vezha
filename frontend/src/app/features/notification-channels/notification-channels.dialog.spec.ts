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
import { AuthService } from '../../core/auth/auth.service';
import { ClusterChannel } from '../../core/models/notification-channel.model';
import { apiChannel, catalogKind, catalogWire, validValue } from './testing/channel-fixtures.testing';
import en from '../../../../public/assets/i18n/en.json';

/**
 * VEZHA-208 S7c-3: the two fixes that only the REAL dialog can show (NzModalService in the overlay of the document, the real
 * form, the real page, HTTP by HttpTestingController).
 *
 * QA-8: Esc, the close button and Cancel while a save is in flight must not close the dialog (the channel was created, the
 * list stayed stale, and the user could create it twice). When the save fails the dialog closes as before.
 * QA-9: after a keyboard delete the focus lands on a control that is still there (Add), not on the page.
 *
 * Planted failures (each turns a case red): drop `nzOnCancel` from the dialog config (Esc and the close button cases);
 * return `true` instead of `undefined` (the not-saving case: the dialog would close with a truthy result and the page
 * would treat it as a saved channel); drop the `saving()` guard of `cancel()` or the `[disabled]` of the Cancel button;
 * drop `focusAfterRemoval()` from either delete path.
 */
describe('NotificationChannelsComponent: the real dialog (VEZHA-208 S7c-3)', () => {
  const CLUSTER = 'cluster-1';
  const ME = 'user-1';
  const BASE = `/api/clusters/${CLUSTER}/notification-channels`;

  let fixture: ComponentFixture<NotificationChannelsComponent>;
  let component: NotificationChannelsComponent;
  let http: HttpTestingController;

  async function boot(channels: ClusterChannel[]): Promise<void> {
    await TestBed.configureTestingModule({
      imports: [NotificationChannelsComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        { provide: NzMessageService, useValue: { success: vi.fn(), error: vi.fn() } },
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
    http.expectOne(BASE).flush(channels);
    http.expectOne(`/api/clusters/${CLUSTER}/notification-channel-kinds`).flush(catalogWire());
    http.match(`/api/clusters/${CLUSTER}/members`).forEach((r) => r.flush([]));
    await settle();
    answerHistory();
    await settle();
  }

  function answerHistory(): void {
    http
      .match((r) => r.url === `/api/clusters/${CLUSTER}/notification-deliveries`)
      .filter((r) => !r.cancelled)
      .forEach((r) => r.flush([]));
  }

  async function settle(): Promise<void> {
    for (let i = 0; i < 3; i++) {
      fixture.detectChanges();
      await fixture.whenStable();
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
    fixture.detectChanges();
  }

  /** jsdom plays no CSS animation: end the leave animation so the dialog is destroyed and restores focus. */
  async function finishDialogAnimations(): Promise<void> {
    for (const dialog of Array.from(document.body.querySelectorAll('.ant-modal'))) {
      dialog.dispatchEvent(new Event('animationend'));
    }
    await settle();
  }

  const body = (): HTMLElement => document.body;
  const q = (testId: string): HTMLElement | null => body().querySelector(`[data-testid="${testId}"]`);
  const dialogOpen = (): boolean => body().querySelector('app-channel-form') !== null;
  const rows = (): number => body().querySelectorAll('[data-testid="channel-row"]').length;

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

  async function submitAndWait(): Promise<TestRequest> {
    (body().querySelector('form[data-testid="channel-form"]') as HTMLFormElement).dispatchEvent(new Event('submit', { cancelable: true }));
    await settle();
    const posts = http.match((r) => r.method === 'POST' && r.url === BASE);
    expect(posts.length).toBe(1);
    return posts[0];
  }

  const escape = (): void => {
    body().querySelector('.ant-modal-wrap')?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', keyCode: 27, bubbles: true }));
  };

  const created = (): ClusterChannel => apiChannel('webhook', { id: 'c-new', displayName: null, createdBy: ME });

  afterEach(async () => {
    http.match((r) => r.url === `/api/clusters/${CLUSTER}/notification-deliveries`).filter((r) => !r.cancelled).forEach((r) => r.flush([]));
    http.verify();
    for (const dialog of Array.from(document.body.querySelectorAll('.ant-modal-wrap'))) dialog.remove();
  });

  describe('Esc, the close button and Cancel during a save (QA-8)', () => {
    it('Esc during a save leaves the dialog open; when the save answers, the dialog closes and the list shows the channel', async () => {
      await boot([]);
      await openCreateWebhook();
      const post = await submitAndWait();
      expect(component.channels().length).toBe(0);
      escape();
      await settle();
      await finishDialogAnimations();
      expect(dialogOpen(), 'the dialog survived Esc while the save was in flight').toBe(true);
      post.flush(created(), { status: 201, statusText: 'Created' });
      await settle();
      await finishDialogAnimations();
      expect(dialogOpen()).toBe(false);
      expect(component.channels().map((c) => c.id)).toEqual(['c-new']);
      await settle();
      expect(rows()).toBe(1);
      expect(http.match(BASE).length).toBe(0); // one POST only, and nothing else asked
    });

    it('the close button (the x of the dialog) during a save leaves the dialog open', async () => {
      await boot([]);
      await openCreateWebhook();
      const post = await submitAndWait();
      (body().querySelector('.ant-modal-close') as HTMLButtonElement).click();
      await settle();
      await finishDialogAnimations();
      expect(dialogOpen()).toBe(true);
      post.flush(created(), { status: 201, statusText: 'Created' });
      await settle();
      await finishDialogAnimations();
      expect(dialogOpen()).toBe(false);
      expect(component.channels().map((c) => c.id)).toEqual(['c-new']);
    });

    it('Cancel is disabled during a save and a click on it does nothing', async () => {
      await boot([]);
      await openCreateWebhook();
      const post = await submitAndWait();
      const cancel = q('channel-form-cancel') as HTMLButtonElement;
      expect(cancel.disabled).toBe(true);
      cancel.click();
      await settle();
      await finishDialogAnimations();
      expect(dialogOpen()).toBe(true);
      post.flush(created(), { status: 201, statusText: 'Created' });
      await settle();
      await finishDialogAnimations();
      expect(dialogOpen()).toBe(false);
      expect((q('channels-add') as HTMLButtonElement | null)?.disabled).toBe(false);
    });

    it('the component also refuses to cancel while saving (a call that does not come through the button)', async () => {
      await boot([]);
      await openCreateWebhook();
      const post = await submitAndWait();
      const modal = (component as unknown as { modal: NzModalService }).modal;
      (modal.openModals[0].getContentComponent() as unknown as { cancel(): void }).cancel();
      await settle();
      await finishDialogAnimations();
      expect(dialogOpen()).toBe(true);
      post.flush(created(), { status: 201, statusText: 'Created' });
      await settle();
    });

    it('when the save is REFUSED the dialog is free again: Esc closes it and nothing was created', async () => {
      await boot([]);
      await openCreateWebhook();
      const post = await submitAndWait();
      post.flush({ error: 'x' }, { status: 400, statusText: 'Bad Request' });
      await settle();
      expect((q('channel-form-cancel') as HTMLButtonElement).disabled).toBe(false);
      expect(dialogOpen()).toBe(true);
      escape();
      await settle();
      await finishDialogAnimations();
      expect(dialogOpen()).toBe(false);
      expect(component.channels()).toEqual([]);
    });

    it('with nothing in flight Esc closes the dialog with no result: the page adds no channel (undefined, not true)', async () => {
      await boot([]);
      await openCreateWebhook();
      escape();
      await settle();
      await finishDialogAnimations();
      expect(dialogOpen()).toBe(false);
      expect(component.channels()).toEqual([]);
      expect(http.match(BASE).length).toBe(0);
    });

    it('the mask still does not close the dialog, in flight or not', async () => {
      await boot([]);
      await openCreateWebhook();
      (body().querySelector('.ant-modal-wrap') as HTMLElement).dispatchEvent(new MouseEvent('click', { bubbles: true }));
      await settle();
      expect(dialogOpen()).toBe(true);
    });
  });

  describe('focus after a delete (QA-9)', () => {
    const slack = apiChannel('slack', { id: 'c-slack', displayName: 'Slack ops', createdBy: ME });
    const hook = apiChannel('webhook', { id: 'c-hook', displayName: 'Hook', createdBy: ME });

    async function pressDelete(channelId: string): Promise<void> {
      const button = body().querySelector<HTMLButtonElement>(`[data-channel-id="${channelId}"] [data-testid="channel-delete"]`)!;
      button.focus();
      button.click();
      await settle();
      await settle();
      const ok = Array.from(body().querySelectorAll<HTMLButtonElement>('.ant-modal-confirm-btns button')).pop()!;
      ok.click();
      await settle();
    }

    it('after the delete of the only channel focus is on the Add button, not on the page', async () => {
      await boot([slack]);
      await pressDelete('c-slack');
      http.expectOne(`${BASE}/c-slack`).flush(null, { status: 204, statusText: 'No Content' });
      await settle();
      await finishDialogAnimations();
      expect(component.channels()).toEqual([]);
      expect(document.activeElement).toBe(q('channels-add'));
    });

    it('after the delete of one of two channels focus is on Add as well (the row it was on is gone)', async () => {
      await boot([slack, hook]);
      await pressDelete('c-slack');
      http.expectOne(`${BASE}/c-slack`).flush(null, { status: 204, statusText: 'No Content' });
      await settle();
      await finishDialogAnimations();
      expect(component.channels().map((c) => c.id)).toEqual(['c-hook']);
      expect(document.activeElement).toBe(q('channels-add'));
    });

    it('a delete that answers 404 (the channel was gone already) moves the focus the same way', async () => {
      await boot([slack]);
      await pressDelete('c-slack');
      http.expectOne(`${BASE}/c-slack`).flush({ error: 'x' }, { status: 404, statusText: 'Not Found' });
      await settle();
      await finishDialogAnimations();
      expect(component.channels()).toEqual([]);
      expect(document.activeElement).toBe(q('channels-add'));
    });

    it('with Add unavailable (the catalog failed) the focus goes to Refresh, and to the title when nothing else is enabled', async () => {
      await boot([slack]);
      component.catalog.set(null); // Add needs the catalog
      await settle();
      expect((q('channels-add') as HTMLButtonElement).disabled).toBe(true);
      await pressDelete('c-slack');
      http.expectOne(`${BASE}/c-slack`).flush(null, { status: 204, statusText: 'No Content' });
      await settle();
      await finishDialogAnimations();
      expect(document.activeElement).toBe(q('channels-refresh'));
    });

    it('a list AT ITS LIMIT had Add disabled: the delete frees it and the focus goes to it after the render (a disabled button takes none)', async () => {
      await boot([slack, hook]);
      component.catalog.update((c) => (c ? { ...c, limits: { ...c.limits, maxChannels: 2 } } : c));
      await settle();
      expect((q('channels-add') as HTMLButtonElement).disabled).toBe(true);
      await pressDelete('c-slack');
      http.expectOne(`${BASE}/c-slack`).flush(null, { status: 204, statusText: 'No Content' });
      await settle();
      await finishDialogAnimations();
      expect((q('channels-add') as HTMLButtonElement).disabled).toBe(false);
      expect(document.activeElement).toBe(q('channels-add'));
    });

    it('with neither Add nor Refresh usable the focus goes to the page title (it is focusable: tabindex -1)', async () => {
      await boot([slack]);
      component.catalog.set(null); // Add needs the catalog
      await settle();
      await pressDelete('c-slack');
      component.loading.set(true); // Refresh is off while a read is in flight
      http.expectOne(`${BASE}/c-slack`).flush(null, { status: 204, statusText: 'No Content' });
      await settle();
      await finishDialogAnimations();
      expect((q('channels-refresh') as HTMLButtonElement).disabled).toBe(true);
      expect(document.activeElement).toBe(body().querySelector('h1'));
    });

    it('a delete that FAILS does not move the focus to Add (the row is still there)', async () => {
      await boot([slack, hook]);
      await pressDelete('c-slack');
      http.expectOne(`${BASE}/c-slack`).flush({ error: 'x' }, { status: 500, statusText: 'Server Error' });
      await settle();
      await finishDialogAnimations();
      expect(component.channels().length).toBe(2);
      expect(document.activeElement).not.toBe(q('channels-add'));
    });
  });
});
