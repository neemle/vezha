import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { NZ_MODAL_DATA, NzModalRef } from 'ng-zorro-antd/modal';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { ChannelFormComponent, ChannelFormData, SAVE_STALL_MS } from './channel-form.component';
import { ClusterChannel } from '../../core/models/notification-channel.model';
import { TEST_CATALOG, apiChannel, catalogKind, requiredValues } from './testing/channel-fixtures.testing';
import en from '../../../../public/assets/i18n/en.json';

/**
 * VEZHA-208 S7c-4 (QA3-7) at the level of the form alone: the clock of a save that has no answer, and what the form tells the
 * page when it is destroyed while one is out. The page and the real dialog are in `notification-channels.s7c4.spec.ts`.
 *
 * The cases: the stall time (`SAVE_STALL_MS` exactly), `mayClose` through the whole life of a save, a second submit refused
 * during the stall, a reload (a GET after a version conflict) that hangs may be left too but tells the page nothing,
 * the page told once and only for a save, a late answer after the dialog is gone harming nothing, the timer cleared.
 *
 * Planted failures (each turns a case red): the stall time shortened or lengthened by a millisecond; the timer not cleared
 * on an answer (the "answered" case); `mayClose` not read by `cancel()`; `onSaveUnknown` called for a reload, called with
 * nothing in flight, called twice, or not called; the timer left running after destroy.
 */
describe('ChannelFormComponent: the save that has no answer (VEZHA-208 S7c-4, QA3-7)', () => {
  const CLUSTER = 'cluster-1';
  let fixture: ComponentFixture<ChannelFormComponent>;
  let component: ChannelFormComponent;
  let http: HttpTestingController;
  let ref: { close: ReturnType<typeof vi.fn> };
  let unknown: ReturnType<typeof vi.fn<() => void>>;
  let late: ReturnType<typeof vi.fn<(saved: ClusterChannel) => void>>;

  async function open(channel: ClusterChannel | null = null): Promise<void> {
    ref = { close: vi.fn() };
    unknown = vi.fn<() => void>();
    late = vi.fn<(saved: ClusterChannel) => void>();
    const data: ChannelFormData = { clusterId: CLUSTER, channel, catalog: TEST_CATALOG, onSaveUnknown: unknown, onSavedAfterLeaving: late };
    await TestBed.configureTestingModule({
      imports: [ChannelFormComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: NZ_MODAL_DATA, useValue: data },
        { provide: NzModalRef, useValue: ref },
      ],
    }).compileComponents();
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', en);
    translate.use('en');
    http = TestBed.inject(HttpTestingController);
    fixture = TestBed.createComponent(ChannelFormComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
    await fixture.whenStable();
  }

  const fillWebhook = (): void => {
    component.onKind('webhook');
    const kind = catalogKind('webhook')!;
    for (const field of kind.fields) {
      const value = requiredValues(kind)[field.name];
      if (value !== undefined) component.setValue(field, value);
    }
  };

  const tick = async (ms: number): Promise<void> => {
    await vi.advanceTimersByTimeAsync(ms);
    fixture.detectChanges();
  };

  afterEach(() => {
    vi.useRealTimers();
    http?.match(() => true);
    TestBed.resetTestingModule();
  });

  it('SAVE_STALL_MS is 30 seconds', () => {
    expect(SAVE_STALL_MS).toBe(30_000);
  });

  it('with nothing in flight the dialog may be closed, and is not stalled', async () => {
    await open();
    expect(component.saving()).toBe(false);
    expect(component.stalled()).toBe(false);
    expect(component.mayClose()).toBe(true);
  });

  it('a save: mayClose is false at once and until the stall; stalled flips exactly at SAVE_STALL_MS, and mayClose with it', async () => {
    await open();
    fillWebhook();
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    component.submit();
    http.expectOne({ method: 'POST', url: `/api/clusters/${CLUSTER}/notification-channels` });
    expect(component.saving()).toBe(true);
    expect(component.mayClose()).toBe(false);
    await tick(SAVE_STALL_MS - 1);
    expect(component.stalled()).toBe(false);
    expect(component.mayClose()).toBe(false);
    await tick(1);
    expect(component.stalled()).toBe(true);
    expect(component.mayClose()).toBe(true);
    expect(component.saving()).toBe(true); // still waiting: the request is out
  });

  it('cancel() does nothing before the stall and closes (with no result) after it', async () => {
    await open();
    fillWebhook();
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    component.submit();
    await tick(SAVE_STALL_MS - 1);
    component.cancel();
    expect(ref.close).not.toHaveBeenCalled();
    await tick(1);
    component.cancel();
    expect(ref.close).toHaveBeenCalledTimes(1);
    expect(ref.close).toHaveBeenCalledWith(null);
  });

  it('a second submit during the stall sends nothing (a stalled save is not a free dialog: no double create)', async () => {
    await open();
    fillWebhook();
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    component.submit();
    await tick(SAVE_STALL_MS + 1000);
    component.submit();
    expect(http.match((r) => r.method === 'POST').length).toBe(1);
  });

  it('an answer clears the clock: a minute later the form is not stalled (and mayClose is true because nothing is in flight)', async () => {
    await open();
    fillWebhook();
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    component.submit();
    await tick(20_000);
    http.expectOne({ method: 'POST', url: `/api/clusters/${CLUSTER}/notification-channels` }).flush(apiChannel('webhook', { id: 'c-1', createdBy: 'u' }), { status: 201, statusText: 'Created' });
    expect(component.saving()).toBe(false);
    expect(ref.close).toHaveBeenCalledTimes(1);
    await tick(SAVE_STALL_MS * 2);
    expect(component.stalled()).toBe(false);
    expect(component.mayClose()).toBe(true);
  });

  it('a refusal clears the clock too, and a second save then has a fresh clock of its own', async () => {
    await open();
    fillWebhook();
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    component.submit();
    await tick(25_000);
    http.expectOne({ method: 'POST', url: `/api/clusters/${CLUSTER}/notification-channels` }).flush({ error: 'x' }, { status: 400, statusText: 'Bad Request' });
    expect(component.saving()).toBe(false);
    await tick(10_000); // 35 s since the first submit: the OLD clock would have fired by now
    expect(component.stalled()).toBe(false);
    component.submit();
    await tick(SAVE_STALL_MS - 1);
    expect(component.stalled()).toBe(false);
    await tick(1);
    expect(component.stalled()).toBe(true);
  });

  describe('what the page is told when the dialog is destroyed', () => {
    it('during a stalled save: once, "the result is unknown"', async () => {
      await open();
      fillWebhook();
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      component.submit();
      await tick(SAVE_STALL_MS);
      fixture.destroy();
      expect(unknown).toHaveBeenCalledTimes(1);
    });

    it('during a save that has not stalled yet (a navigation took the dialog): the same', async () => {
      await open();
      fillWebhook();
      component.submit();
      fixture.destroy();
      expect(unknown).toHaveBeenCalledTimes(1);
    });

    it('with nothing in flight: nothing', async () => {
      await open();
      fillWebhook();
      fixture.destroy();
      expect(unknown).not.toHaveBeenCalled();
    });

    it('after a save that was answered (the dialog closes itself): nothing', async () => {
      await open();
      fillWebhook();
      component.submit();
      http.expectOne({ method: 'POST', url: `/api/clusters/${CLUSTER}/notification-channels` }).flush(apiChannel('webhook', { id: 'c-1', createdBy: 'u' }), { status: 201, statusText: 'Created' });
      fixture.destroy();
      expect(unknown).not.toHaveBeenCalled();
    });

    it('after a refused save: nothing (the user saw the refusal and left)', async () => {
      await open();
      fillWebhook();
      component.submit();
      http.expectOne({ method: 'POST', url: `/api/clusters/${CLUSTER}/notification-channels` }).flush({ error: 'x' }, { status: 400, statusText: 'Bad Request' });
      fixture.destroy();
      expect(unknown).not.toHaveBeenCalled();
    });

    it('the destroy ends the clock: no timer fires on a form that is gone', async () => {
      await open();
      fillWebhook();
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      component.submit();
      fixture.destroy();
      expect(vi.getTimerCount()).toBe(0);
    });

    it('a late answer after the dialog is gone harms nothing: no throw, the page is not told "unknown" again, it gets the channel', async () => {
      await open();
      fillWebhook();
      component.submit();
      const post = http.expectOne({ method: 'POST', url: `/api/clusters/${CLUSTER}/notification-channels` });
      fixture.destroy();
      const saved = apiChannel('webhook', { id: 'c-1', createdBy: 'u' });
      expect(() => post.flush(saved, { status: 201, statusText: 'Created' })).not.toThrow();
      expect(unknown).toHaveBeenCalledTimes(1);
      expect(late).toHaveBeenCalledTimes(1);
      expect(late).toHaveBeenCalledWith(saved);
      expect(ref.close).not.toHaveBeenCalled(); // nothing to close: the page was told directly
    });
  });

  describe('the moment of leaving (a browser pass found the answer arriving between the close and the destroy)', () => {
    const SAVED = (): ClusterChannel => apiChannel('webhook', { id: 'c-1', createdBy: 'u' });

    it('abandon() with nothing in flight, with a reload, and after the answer tells the page nothing', async () => {
      await open(apiChannel('webhook', { id: 'c-1', displayName: 'Hook', createdBy: 'u' }));
      component.abandon();
      expect(unknown).not.toHaveBeenCalled();
      component.reload();
      component.abandon();
      expect(unknown).not.toHaveBeenCalled();
    });

    it('cancel() after the stall tells the page AT ONCE (not at the destroy); the destroy that follows does not tell it again', async () => {
      await open();
      fillWebhook();
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      component.submit();
      await tick(SAVE_STALL_MS);
      component.cancel();
      expect(unknown).toHaveBeenCalledTimes(1);
      fixture.destroy();
      expect(unknown).toHaveBeenCalledTimes(1);
    });

    it('abandon() twice tells the page once', async () => {
      await open();
      fillWebhook();
      component.submit();
      component.abandon();
      component.abandon();
      expect(unknown).toHaveBeenCalledTimes(1);
    });

    it('the answer arriving AFTER the leave and BEFORE the destroy reaches the page as a saved channel; the dialog is not closed a second time', async () => {
      await open();
      fillWebhook();
      component.submit();
      component.abandon(); // Esc after the stall
      http.expectOne({ method: 'POST', url: `/api/clusters/${CLUSTER}/notification-channels` }).flush(SAVED(), { status: 201, statusText: 'Created' });
      expect(late).toHaveBeenCalledTimes(1);
      expect(ref.close).not.toHaveBeenCalled();
      fixture.destroy();
      expect(unknown).toHaveBeenCalledTimes(1);
    });

    it('an answer that comes while the dialog is still open closes it with the channel as before (the late path is only for a dialog that was left)', async () => {
      await open();
      fillWebhook();
      component.submit();
      http.expectOne({ method: 'POST', url: `/api/clusters/${CLUSTER}/notification-channels` }).flush(SAVED(), { status: 201, statusText: 'Created' });
      expect(ref.close).toHaveBeenCalledTimes(1);
      expect(late).not.toHaveBeenCalled();
    });

    it('a refusal after the leave tells the page nothing more (it already said "unknown"; a refusal is a known result nobody can show)', async () => {
      await open();
      fillWebhook();
      component.submit();
      component.abandon();
      http.expectOne({ method: 'POST', url: `/api/clusters/${CLUSTER}/notification-channels` }).flush({ error: 'x' }, { status: 400, statusText: 'Bad Request' });
      expect(late).not.toHaveBeenCalled();
      expect(unknown).toHaveBeenCalledTimes(1);
    });
  });

  describe('a RELOAD (the GET after a version conflict) that hangs', () => {
    const existing = apiChannel('webhook', { id: 'c-1', displayName: 'Hook', createdBy: 'u' });

    it('may be left after the stall like a save, and tells the page nothing (nothing was being written)', async () => {
      await open(existing);
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      component.reload();
      http.expectOne({ method: 'GET', url: `/api/clusters/${CLUSTER}/notification-channels/c-1` });
      expect(component.mayClose()).toBe(false);
      await tick(SAVE_STALL_MS);
      expect(component.stalled()).toBe(true);
      expect(component.mayClose()).toBe(true);
      fixture.destroy();
      expect(unknown).not.toHaveBeenCalled();
    });

    it('answered in time: the dialog is free again and the clock is cleared', async () => {
      await open(existing);
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      component.reload();
      await tick(5000);
      http.expectOne({ method: 'GET', url: `/api/clusters/${CLUSTER}/notification-channels/c-1` }).flush(existing);
      expect(component.saving()).toBe(false);
      await tick(SAVE_STALL_MS * 2);
      expect(component.stalled()).toBe(false);
    });
  });
});
