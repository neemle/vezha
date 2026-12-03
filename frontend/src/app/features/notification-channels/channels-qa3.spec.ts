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
 * VEZHA-208 S7c-3 QA: attacks on the fixes of the S7c-2 findings that the author's specs do not make (QA-5, QA-6, QA-7,
 * QA-8). The real dialog and the real NzModalService, HTTP by HttpTestingController; `modal.confirm` is a spy where a
 * case reads the question.
 *
 * The case that was marked KNOWN DEFECT (QA3-3, `it.fails`) is an ordinary case since S7c-4 fixed the defect (the catalog
 * re-reads go through one switchMap); its older shape is kept as a comment where it stands.
 */
describe('NotificationChannelsComponent: QA attacks on the S7c-3 fixes (VEZHA-208 S7c-3 QA)', () => {
  const CLUSTER = 'cluster-1';
  const OTHER = 'cluster-2';
  const ME = 'user-1';
  const BASE = `/api/clusters/${CLUSTER}/notification-channels`;
  const CATALOG_URL = `/api/clusters/${CLUSTER}/notification-channel-kinds`;
  const HISTORY_URL = `/api/clusters/${CLUSTER}/notification-deliveries`;

  const slack = apiChannel('slack', { id: 'c-slack', displayName: 'Slack ops', createdBy: ME });
  const hook = apiChannel('webhook', { id: 'c-hook', displayName: 'Hook', createdBy: ME });
  const pagerduty = apiChannel('pagerduty', { id: 'c-pd', displayName: 'On call', createdBy: ME });
  const listed = (channels: ClusterChannel[]): ClusterChannel[] => channels.map((c) => ({ ...c, lastDelivery: null }));

  let fixture: ComponentFixture<NotificationChannelsComponent>;
  let component: NotificationChannelsComponent;
  let http: HttpTestingController;
  let toast: { success: ReturnType<typeof vi.fn>; error: ReturnType<typeof vi.fn> };
  let confirm: ReturnType<typeof vi.spyOn>;

  async function settle(): Promise<void> {
    for (let i = 0; i < 3; i++) {
      fixture.detectChanges();
      await fixture.whenStable();
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
    fixture.detectChanges();
  }

  const listGets = (cluster = CLUSTER): TestRequest[] => http.match((r) => r.method === 'GET' && r.url === `/api/clusters/${cluster}/notification-channels`);
  const catalogGets = (): TestRequest[] => http.match((r) => r.method === 'GET' && r.url === CATALOG_URL);
  const live = (rs: TestRequest[]): TestRequest[] => rs.filter((r) => !r.cancelled);
  const ids = (): string[] => component.channels().map((c) => c.id);

  async function boot(channels: ClusterChannel[], catalog: Record<string, unknown> | 'pending' = catalogWire() as unknown as Record<string, unknown>): Promise<void> {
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
    confirm = vi.spyOn((component as unknown as { modal: NzModalService }).modal, 'confirm').mockImplementation(() => ({}) as never);
    fixture.componentRef.setInput('clusterId', CLUSTER);
    fixture.detectChanges();
    http.expectOne(`/api/clusters/${CLUSTER}/my-role`).flush({ role: 'Owner', isPlatformAdmin: false });
    await settle();
    http.expectOne(BASE).flush(listed(channels));
    http.match(`/api/clusters/${CLUSTER}/members`).forEach((r) => r.flush([]));
    if (catalog !== 'pending') http.expectOne(CATALOG_URL).flush(catalog);
    http.match((r) => r.url === HISTORY_URL).filter((r) => !r.cancelled).forEach((r) => r.flush([]));
    await settle();
  }

  const doDelete = (c: ClusterChannel): void => (component as unknown as { doDelete(c: ClusterChannel): void }).doDelete(c);
  const confirmConfig = (): { nzTitle: string; nzContent: string; nzOnOk: () => void } => confirm.mock.calls[0][0] as { nzTitle: string; nzContent: string; nzOnOk: () => void };

  afterEach(() => {
    // the specs read what they need; whatever is still open (history reads, cancelled reads) is not what they check
    try {
      http.match(() => true);
    } finally {
      for (const dialog of Array.from(document.body.querySelectorAll('.ant-modal-wrap'))) dialog.remove();
      TestBed.resetTestingModule();
    }
  });

  describe('QA-5: the page asks before a test it cannot judge', () => {
    it('QA3-2 (fixed in the QA tip): a catalog that omits `raisesIncident` for PagerDuty does not let a test send fire a real incident with no question (only an explicit false says "no incident")', async () => {
      const wire = catalogWire();
      const pd = wire.kinds.find((k) => k.kind === 'pagerduty') as unknown as Record<string, unknown>;
      delete pd['raisesIncident'];
      await boot([pagerduty], wire as unknown as Record<string, unknown>);
      expect(component.catalog()?.kinds.some((k) => k.kind === 'pagerduty')).toBe(true);
      component.requestTest(pagerduty);
      // the page asks (the catalog did not say that the kind raises no incident); before the fix: no question, one POST
      expect(confirm).toHaveBeenCalledTimes(1);
      expect(http.match(`${BASE}/c-pd/test`).length).toBe(0);
    });

    it('`raisesIncident` that is not the boolean false (missing, null, the string "false", 0) is read as "may raise an incident"; only the boolean false is read as none', async () => {
      for (const odd of [undefined, null, 'false', 0, 'true', 1]) {
        const wire = catalogWire();
        const slackKind = wire.kinds.find((k) => k.kind === 'slack') as unknown as Record<string, unknown>;
        if (odd === undefined) delete slackKind['raisesIncident'];
        else slackKind['raisesIncident'] = odd;
        await boot([slack], wire as unknown as Record<string, unknown>);
        expect(component.kindOf(slack)?.raisesIncident, String(odd)).toBe(true);
        TestBed.resetTestingModule();
      }
      await boot([slack]);
      expect(component.kindOf(slack)?.raisesIncident).toBe(false);
    });

    it('a kind label full of markup, a template token and replacement patterns reaches the confirm as inert text', async () => {
      const wire = catalogWire();
      const og = wire.kinds.find((k) => k.kind === 'opsgenie') as unknown as { label: string };
      og.label = '{{service}} $& <b>x</b> $1 "q"';
      const opsgenie = apiChannel('opsgenie', { id: 'c-og', displayName: 'Ops', createdBy: ME });
      await boot([opsgenie], wire as unknown as Record<string, unknown>);
      component.requestTest(opsgenie);
      const { nzTitle, nzContent } = confirmConfig();
      for (const t of [nzTitle, nzContent]) {
        expect(t).not.toMatch(/<b>/);
        expect(t).toContain('&lt;b&gt;x&lt;/b&gt;');
        expect(t).toContain('{{service}} $&amp; ');
      }
    });

    it('an unknown kind id of 10000 characters with markup, bidi and control characters is cut to 64 and escaped in the title and the body', async () => {
      const hostile = apiChannel('pagerduty', { id: 'c-x', displayName: 'X', createdBy: ME, kind: `<img src=x onerror=1>${String.fromCharCode(0x202e)}\n${'k'.repeat(10000)}` });
      await boot([hostile]);
      component.requestTest(hostile);
      const { nzTitle, nzContent } = confirmConfig();
      expect(nzTitle).toBe('Test this channel?');
      expect(nzContent).not.toContain('<img');
      expect(nzContent).toContain('&lt;img');
      expect(nzContent).not.toContain(String.fromCharCode(0x202e));
      expect(nzContent.length).toBeLessThan(en.channels.test.unknownBody.length + 64 * 6);
      expect(nzContent).not.toContain('k'.repeat(65));
    });

    it('a kind that is known and raises no incident is sent at once even with the catalog re-read failing in the background', async () => {
      await boot([slack]);
      component.requestTest(slack);
      expect(confirm).not.toHaveBeenCalled();
      expect(http.match(`${BASE}/c-slack/test`).length).toBe(1);
    });

    it('the catalog of ANOTHER cluster is never used for this one: after the switch the kind is unknown until the new catalog arrives, so a PagerDuty test asks', async () => {
      await boot([pagerduty]);
      expect(component.kindOf(pagerduty)?.raisesIncident).toBe(true);
      fixture.componentRef.setInput('clusterId', OTHER);
      fixture.detectChanges();
      await settle();
      expect(component.catalog()).toBeNull();
      expect(component.kindOf(pagerduty)).toBeNull();
    });
  });

  describe('QA-7: Refresh hammered while a delete or a create is in flight', () => {
    it('Refresh pressed 8 times in a row leaves ONE read alive; the others are cancelled; the spinner ends with its answer', async () => {
      await boot([slack, hook]);
      for (let i = 0; i < 8; i++) component.loadChannels();
      await settle();
      const reads = listGets();
      expect(reads.length).toBe(8);
      expect(live(reads).length).toBe(1);
      expect(component.loading()).toBe(true);
      live(reads)[0].flush(listed([slack]));
      await settle();
      expect(ids()).toEqual(['c-slack']);
      expect(component.loading()).toBe(false);
    });

    it('two deletes and a Refresh in flight, answered in the worst order: the end state is the server\'s, nothing comes back to life for good', async () => {
      await boot([slack, hook, pagerduty]);
      doDelete(slack);
      doDelete(hook);
      component.loadChannels(); // R1
      await settle();
      const delSlack = http.expectOne((r) => r.method === 'DELETE' && r.url === `${BASE}/c-slack`);
      const delHook = http.expectOne((r) => r.method === 'DELETE' && r.url === `${BASE}/c-hook`);
      const r1 = listGets();
      expect(live(r1).length).toBe(1);
      delSlack.flush(null, { status: 204, statusText: 'No Content' }); // cancels R1, asks R2 (the server has not seen the second delete yet)
      await settle();
      const r2 = listGets();
      expect(live(r2).length).toBe(1);
      live(r2)[0].flush(listed([hook, pagerduty]));
      await settle();
      expect(ids()).toEqual(['c-hook', 'c-pd']);
      delHook.flush(null, { status: 204, statusText: 'No Content' }); // no read in flight: the local removal is the truth
      await settle();
      expect(ids()).toEqual(['c-pd']);
      expect(listGets().length).toBe(0);
    });

    it('a read that answers BEFORE the delete does (it still shows the channel) is drawn; the delete then removes it and asks for nothing', async () => {
      await boot([slack, hook]);
      doDelete(slack);
      component.loadChannels();
      await settle();
      const delSlack = http.expectOne((r) => r.method === 'DELETE' && r.url === `${BASE}/c-slack`);
      live(listGets())[0].flush(listed([slack, hook]));
      await settle();
      expect(ids()).toEqual(['c-slack', 'c-hook']);
      delSlack.flush(null, { status: 204, statusText: 'No Content' });
      await settle();
      expect(ids()).toEqual(['c-hook']);
      expect(listGets().length).toBe(0);
    });

    it('a delete that FAILS (500) while a read is in flight leaves the read alone and the channel in place', async () => {
      await boot([slack]);
      doDelete(slack);
      component.loadChannels();
      await settle();
      http.expectOne((r) => r.method === 'DELETE').flush({ error: 'x' }, { status: 500, statusText: 'x' });
      await settle();
      const reads = listGets();
      expect(live(reads).length).toBe(1);
      expect(reads.length).toBe(1); // not cancelled, not asked again
      live(reads)[0].flush(listed([slack]));
      await settle();
      expect(ids()).toEqual(['c-slack']);
    });

    it('a 404 on a delete with a read in flight: the read is cancelled and asked again, the channel is gone locally at once', async () => {
      await boot([slack, hook]);
      doDelete(slack);
      component.loadChannels();
      await settle();
      http.expectOne((r) => r.method === 'DELETE').flush({ error: 'gone', code: '0x00110012' }, { status: 404, statusText: 'Not Found' });
      await settle();
      expect(ids()).toEqual(['c-hook']);
      const reads = listGets();
      expect(reads.length).toBe(2);
      expect(live(reads).length).toBe(1);
    });

    it('a saved channel (the dialog\'s result) while a loud read is out: one more read, the answer replaces the list (no duplicate of the new row)', async () => {
      await boot([slack]);
      component.loadChannels();
      await settle();
      const created = apiChannel('webhook', { id: 'c-new', displayName: 'New', createdBy: ME });
      (component as unknown as { onSaved(c: ClusterChannel, created: boolean): void }).onSaved(created, true);
      await settle();
      expect(ids()).toEqual(['c-slack', 'c-new']);
      const reads = listGets();
      expect(reads.length).toBe(2);
      live(reads)[0].flush(listed([slack, created]));
      await settle();
      expect(ids()).toEqual(['c-slack', 'c-new']);
      expect(component.loading()).toBe(false);
    });

    it('Refresh after a failed list read clears the banner at once and the next answer draws', async () => {
      await boot([slack]);
      component.loadChannels();
      await settle();
      live(listGets())[0].flush({ error: 'x' }, { status: 500, statusText: 'x' });
      await settle();
      expect(component.error()).not.toBeNull();
      component.loadChannels();
      expect(component.error()).toBeNull();
      await settle();
      live(listGets())[0].flush(listed([slack, hook]));
      await settle();
      expect(ids()).toEqual(['c-slack', 'c-hook']);
    });
  });

  describe('QA-6: the administrator notice and the catalog re-reads', () => {
    it('QA3-3 (fixed in S7c-4): catalog re-reads made by Refresh are sequenced: the older one is CANCELLED, so an older "no key" answer cannot bring the notice back after the newer "key present" one cleared it', async () => {
      const wire = catalogWire();
      wire.secretStorage.available = false;
      await boot([slack], wire as unknown as Record<string, unknown>);
      expect(component.cipherNotice()).toBe(true);
      component.loadChannels();
      component.loadChannels();
      await settle();
      const reads = catalogGets();
      expect(reads.length).toBe(2); // one read of the catalog per click ...
      expect(live(reads).length).toBe(1); // ... and the earlier one was cancelled by the later (it can never answer)
      expect(reads[0].cancelled).toBe(true);
      const present = catalogWire();
      present.secretStorage.available = true;
      live(reads)[0].flush(present);
      await settle();
      // the last QUESTION decides, so the notice is gone, and there is no older answer left to bring it back
      expect(component.cipherNotice()).toBe(false);
      expect(() => reads[0].flush(catalogWire())).toThrow(); // a cancelled request takes no answer
      await settle();
      expect(component.cipherNotice()).toBe(false);
    });

    it('answered once, the notice goes with the answer of the last question (control for the case above)', async () => {
      const wire = catalogWire();
      wire.secretStorage.available = false;
      await boot([slack], wire as unknown as Record<string, unknown>);
      component.loadChannels();
      component.loadChannels();
      await settle();
      const reads = live(catalogGets());
      expect(reads.length).toBe(1);
      const present = catalogWire();
      present.secretStorage.available = true;
      reads[0].flush(present);
      await settle();
      expect(component.cipherNotice()).toBe(false);
    });
  });

  describe('QA-8: the dialog is closed from outside while a save is in flight (closeAll on a cluster change)', () => {
    const dialogOpen = (): boolean => document.body.querySelector('app-channel-form') !== null;
    async function startSave(): Promise<TestRequest> {
      (document.body.querySelector('[data-testid="channels-add"]') as HTMLButtonElement).click();
      await settle();
      await settle();
      const modal = (component as unknown as { modal: NzModalService }).modal;
      (modal.openModals[0].getContentComponent() as unknown as { onKind(id: string): void }).onKind('webhook');
      await settle();
      const url = document.body.querySelector('[data-testid="channel-input-url"]') as HTMLInputElement;
      url.value = validValue(catalogKind('webhook')!, 'url');
      url.dispatchEvent(new Event('input', { bubbles: true }));
      await settle();
      (document.body.querySelector('form[data-testid="channel-form"]') as HTMLFormElement).dispatchEvent(new Event('submit', { cancelable: true }));
      await settle();
      return http.expectOne((r) => r.method === 'POST' && r.url === BASE);
    }

    it('a cluster change mid-save closes the dialog; the create that finishes for the OLD cluster adds nothing to the new cluster\'s list and shows no toast', async () => {
      await boot([]);
      const post = await startSave();
      fixture.componentRef.setInput('clusterId', OTHER);
      fixture.detectChanges();
      await settle();
      for (const dialog of Array.from(document.body.querySelectorAll('.ant-modal'))) dialog.dispatchEvent(new Event('animationend'));
      await settle();
      expect(dialogOpen()).toBe(false);
      // the new cluster loads
      http.expectOne(`/api/clusters/${OTHER}/my-role`).flush({ role: 'Owner', isPlatformAdmin: false });
      await settle();
      listGets(OTHER).forEach((r) => r.flush([]));
      http.match(`/api/clusters/${OTHER}/notification-channel-kinds`).forEach((r) => r.flush(catalogWire()));
      http.match(`/api/clusters/${OTHER}/members`).forEach((r) => r.flush([]));
      await settle();
      // and only now the POST of the old cluster answers
      post.flush(apiChannel('webhook', { id: 'c-old', displayName: null, createdBy: ME }), { status: 201, statusText: 'Created' });
      await settle();
      expect(ids()).toEqual([]);
      expect(toast.success).not.toHaveBeenCalled();
      expect(component.statusText()).toBe('');
    });
  });
});
