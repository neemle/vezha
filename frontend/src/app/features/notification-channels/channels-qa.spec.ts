import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, signal } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting, TestRequest } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { Subject } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { NotificationChannelsComponent } from './notification-channels.component';
import { AuthService } from '../../core/auth/auth.service';
import { ChannelDelivery, ClusterChannel } from '../../core/models/notification-channel.model';
import { MyRole } from '../../core/utils/server-roles';
import { apiChannel, catalogWire, delivery } from './testing/channel-fixtures.testing';
import en from '../../../../public/assets/i18n/en.json';

/**
 * VEZHA-208 S7c-2 QA: attacks on the page that the author's specs do not make: a hostile label reaching an HTML sink,
 * a page without a catalog that sends a real incident, a stale list answer that overwrites a local change, a notice that
 * outlives its cause, and a "newest" claim that the S7d-1 cursor cannot back (F-3).
 */
describe('NotificationChannelsComponent: QA attacks (VEZHA-208 S7c-2)', () => {
  const CLUSTER = 'cluster-1';
  const ME = 'user-1';
  const BASE = `/api/clusters/${CLUSTER}/notification-channels`;
  const CATALOG_URL = `/api/clusters/${CLUSTER}/notification-channel-kinds`;
  const HISTORY_URL = `/api/clusters/${CLUSTER}/notification-deliveries`;
  const OWNER: MyRole = { role: 'Owner', isPlatformAdmin: false };

  const slack = apiChannel('slack', { id: 'c-slack', displayName: 'Slack ops', createdBy: ME });
  const pagerduty = apiChannel('pagerduty', { id: 'c-pd', displayName: 'On call', createdBy: ME });

  let fixture: ComponentFixture<NotificationChannelsComponent>;
  let component: NotificationChannelsComponent;
  let http: HttpTestingController;
  let modalConfirm: ReturnType<typeof vi.fn>;
  let afterClose: Subject<ClusterChannel | null>;

  async function create(): Promise<void> {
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
    const modal = (component as unknown as { modal: NzModalService }).modal as unknown as Record<string, unknown>;
    afterClose = new Subject();
    modal['create'] = vi.fn(() => ({ afterClose, close: vi.fn(), getElement: () => null }));
    modalConfirm = vi.fn();
    modal['confirm'] = modalConfirm;
    fixture.componentRef.setInput('clusterId', CLUSTER);
  }

  async function settle(): Promise<void> {
    for (let i = 0; i < 3; i++) {
      fixture.detectChanges();
      await fixture.whenStable();
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
    fixture.detectChanges();
  }

  const open = (url: string): TestRequest[] => http.match((r) => r.url === url).filter((r) => !r.cancelled);
  const listed = (channels: ClusterChannel[]): ClusterChannel[] => channels.map((c) => ({ ...c, lastDelivery: null }));

  async function boot(channels: ClusterChannel[], catalog: unknown = catalogWire(), history: ChannelDelivery[] = []): Promise<void> {
    await create();
    fixture.detectChanges();
    http.expectOne(`/api/clusters/${CLUSTER}/my-role`).flush(OWNER);
    await settle();
    http.expectOne(BASE).flush(listed(channels));
    http.match(`/api/clusters/${CLUSTER}/members`).forEach((m) => m.flush([]));
    await settle();
    open(CATALOG_URL).forEach((r) =>
      typeof catalog === 'object' && catalog !== null && 'refuse' in catalog
        ? r.flush({ error: 'x' }, { status: (catalog as { refuse: number }).refuse, statusText: 'x' })
        : r.flush(catalog as Record<string, unknown>),
    );
    open(HISTORY_URL).forEach((r) => r.flush(history));
    await settle();
  }

  const text = (): string => (fixture.nativeElement as HTMLElement).textContent ?? '';

  afterEach(() => {
    try {
      open(CATALOG_URL).forEach((r) => r.flush(catalogWire()));
      open(HISTORY_URL).forEach((r) => r.flush([]));
      http.verify();
    } finally {
      TestBed.resetTestingModule();
    }
  });

  describe('a hostile label from the catalog and the HTML sink of a confirm (QA-4)', () => {
    it('the incident confirm never carries the server\'s label as markup (nzContent of a confirm is rendered as HTML)', async () => {
      const wire = catalogWire();
      const pd = wire.kinds.find((k) => k.kind === 'pagerduty')!;
      pd.label = '<img src=x onerror=alert(1)>';
      await boot([pagerduty], wire);
      component.requestTest(pagerduty);
      expect(modalConfirm).toHaveBeenCalledTimes(1);
      const config = modalConfirm.mock.calls[0][0] as { nzContent: string; nzTitle: string };
      expect(config.nzContent).not.toMatch(/<img/i);
      expect(config.nzContent).toContain('&lt;img');
      // the TITLE of a confirm is an HTML sink as well (seen in the browser: <b>Bold</b> in a label rendered bold)
      expect(config.nzTitle).not.toMatch(/<img/i);
      expect(config.nzTitle).toContain('&lt;img');
    });

    it('the delete confirm escapes the name and the kind-label fallback (control)', async () => {
      const wire = catalogWire();
      wire.kinds.find((k) => k.kind === 'slack')!.label = '<img src=x onerror=1>';
      const unnamed = apiChannel('slack', { id: 'c-un', displayName: null, createdBy: ME });
      await boot([unnamed], wire);
      component.confirmDelete(unnamed);
      const config = modalConfirm.mock.calls[0][0] as { nzContent: string };
      expect(config.nzContent).not.toMatch(/<img/i);
    });
  });

  describe('a test send of a kind the page cannot judge always asks first (QA-5, fixed in S7c-3)', () => {
    const confirmConfig = (): { nzContent: string; nzTitle: string; nzOnOk: () => void } => modalConfirm.mock.calls[0][0] as { nzContent: string; nzTitle: string; nzOnOk: () => void };
    const testPosts = (id: string): TestRequest[] => http.match(`${BASE}/${id}/test`);

    it('the catalog answered 503: a PagerDuty channel is not tested until the user confirms (no POST before the confirm)', async () => {
      await boot([pagerduty], { refuse: 503 });
      expect(component.catalog()).toBeNull();
      component.requestTest(pagerduty);
      // a PagerDuty or Opsgenie channel raises a REAL incident: with no catalog the page cannot know it is not one
      expect(modalConfirm).toHaveBeenCalledTimes(1);
      expect(testPosts('c-pd').length).toBe(0);
    });

    it('the catalog could not be reached at all (network error): the same', async () => {
      await create();
      fixture.detectChanges();
      http.expectOne(`/api/clusters/${CLUSTER}/my-role`).flush(OWNER);
      await settle();
      http.expectOne(BASE).flush(listed([pagerduty]));
      http.match(`/api/clusters/${CLUSTER}/members`).forEach((m) => m.flush([]));
      open(CATALOG_URL).forEach((r) => r.error(new ProgressEvent('error')));
      open(HISTORY_URL).forEach((r) => r.flush([]));
      await settle();
      expect(component.catalog()).toBeNull();
      component.requestTest(pagerduty);
      expect(modalConfirm).toHaveBeenCalledTimes(1);
      expect(testPosts('c-pd').length).toBe(0);
    });

    it('the catalog has not answered YET (still in flight): the same', async () => {
      await create();
      fixture.detectChanges();
      http.expectOne(`/api/clusters/${CLUSTER}/my-role`).flush(OWNER);
      await settle();
      http.expectOne(BASE).flush(listed([pagerduty]));
      http.match(`/api/clusters/${CLUSTER}/members`).forEach((m) => m.flush([]));
      open(HISTORY_URL).forEach((r) => r.flush([]));
      await settle();
      expect(component.catalogState()).toBe('loading');
      component.requestTest(pagerduty);
      expect(modalConfirm).toHaveBeenCalledTimes(1);
      expect(testPosts('c-pd').length).toBe(0);
    });

    it('the kind is not in the catalog (a newer server, or a kind the page could not draw): the same, and the confirm names the kind id', async () => {
      const wire = catalogWire();
      wire.kinds = wire.kinds.filter((k) => k.kind !== 'opsgenie');
      const opsgenie = apiChannel('opsgenie', { id: 'c-og', displayName: 'Ops', createdBy: ME });
      await boot([opsgenie], wire);
      expect(component.catalog()).not.toBeNull();
      component.requestTest(opsgenie);
      expect(modalConfirm).toHaveBeenCalledTimes(1);
      expect(confirmConfig().nzContent).toContain('opsgenie');
      expect(testPosts('c-og').length).toBe(0);
    });

    it('confirming sends the test (one POST), and the confirm text is the cautious one: it says the page cannot tell what a test does', async () => {
      await boot([pagerduty], { refuse: 503 });
      component.requestTest(pagerduty);
      expect(confirmConfig().nzTitle).toBe('Test this channel?');
      expect(confirmConfig().nzContent).toMatch(/cannot tell what a test send/i);
      expect(confirmConfig().nzContent).toMatch(/real incident/i);
      confirmConfig().nzOnOk();
      expect(testPosts('c-pd').length).toBe(1);
    });

    it('the confirm text is safe: a hostile kind id is plain text, escaped, with no markup and no control or bidi characters', async () => {
      const hostile = { ...apiChannel('slack', { id: 'c-x', displayName: 'X', createdBy: ME }), kind: '<img src=x onerror=alert(1)>\u202e\u0007' } as ClusterChannel;
      await boot([hostile]);
      component.requestTest(hostile);
      expect(modalConfirm).toHaveBeenCalledTimes(1);
      const { nzContent, nzTitle } = confirmConfig();
      expect(nzContent).not.toMatch(/<img/i);
      expect(nzContent).toContain('&lt;img');
      expect(nzContent).not.toMatch(/[\u202e\u0007]/);
      expect(nzTitle).not.toMatch(/[<&]/);
    });

    it('a kind that is in the catalog and raises no incident (Slack) is still tested without a question (the confirm is not on every test)', async () => {
      await boot([slack]);
      component.requestTest(slack);
      expect(modalConfirm).not.toHaveBeenCalled();
      expect(testPosts('c-slack').length).toBe(1);
    });

    it('a kind that raises an incident and is in the catalog asks with the service name (the incident text, not the cautious one)', async () => {
      await boot([pagerduty]);
      component.requestTest(pagerduty);
      expect(modalConfirm).toHaveBeenCalledTimes(1);
      expect(confirmConfig().nzTitle).toMatch(/^Test .*\?$/);
      expect(confirmConfig().nzTitle).not.toBe('Test this channel?');
      expect(testPosts('c-pd').length).toBe(0);
    });

    it('once the user confirmed, a second press while that test is in flight asks nothing and sends nothing more', async () => {
      await boot([pagerduty], { refuse: 503 });
      component.requestTest(pagerduty);
      confirmConfig().nzOnOk();
      component.requestTest(pagerduty); // in flight now
      expect(modalConfirm).toHaveBeenCalledTimes(1);
      expect(testPosts('c-pd').length).toBe(1); // the one POST of the confirm; the second press added none
    });
  });

  describe('the administrator notice clears when a later read shows the key (QA-6, fixed in S7c-3)', () => {
    const unavailable = (): ReturnType<typeof catalogWire> => {
      const wire = catalogWire();
      wire.secretStorage.available = false;
      return wire;
    };

    it('a save that goes through after the 503 clears the notice (the key was provisioned in between)', async () => {
      await boot([slack]);
      component.cipherMissing.set(true); // a 503 0x00110017 from a delete or a test
      await settle();
      expect(text()).toContain('VEZHA_SECRET_KEYS_FILE');
      component.openCreate();
      afterClose.next(apiChannel('slack', { id: 'new', createdBy: ME })); // the dialog saved a channel: the key exists now
      await settle();
      expect(component.cipherNotice()).toBe(false);
      expect(text()).not.toContain('VEZHA_SECRET_KEYS_FILE');
    });

    it('Refresh reads the catalog again while the notice is up, and the notice goes when it says available', async () => {
      await boot([slack], unavailable());
      expect(component.cipherNotice()).toBe(true);
      component.loadChannels(); // the Refresh button
      http.expectOne(BASE).flush(listed([slack]));
      open(CATALOG_URL).forEach((r) => r.flush(catalogWire())); // available: true
      await settle();
      expect(component.cipherNotice()).toBe(false);
      expect(text()).not.toContain('VEZHA_SECRET_KEYS_FILE');
    });

    it('a 503-raised notice also goes when the re-read catalog says available (the notice comes from two places)', async () => {
      await boot([slack]);
      component.cipherMissing.set(true);
      component.loadCatalog();
      open(CATALOG_URL).forEach((r) => r.flush(catalogWire()));
      await settle();
      expect(component.cipherNotice()).toBe(false);
    });

    it('Refresh clears a notice that BOTH the catalog and an earlier 503 raised when the catalog now says available', async () => {
      await boot([slack], unavailable());
      component.cipherMissing.set(true);
      component.loadChannels();
      http.expectOne(BASE).flush(listed([slack]));
      open(CATALOG_URL).forEach((r) => r.flush(catalogWire()));
      await settle();
      expect(component.cipherMissing()).toBe(false);
      expect(component.cipherNotice()).toBe(false);
    });

    it('Refresh while the catalog still says unavailable keeps the notice; a failed re-read changes nothing shown', async () => {
      await boot([slack], unavailable());
      component.loadChannels();
      http.expectOne(BASE).flush(listed([slack]));
      open(CATALOG_URL).forEach((r) => r.flush(unavailable()));
      await settle();
      expect(component.cipherNotice()).toBe(true);
      component.loadChannels();
      http.expectOne(BASE).flush(listed([slack]));
      open(CATALOG_URL).forEach((r) => r.flush({ error: 'x' }, { status: 503, statusText: 'x' }));
      await settle();
      expect(component.cipherNotice()).toBe(true);
      expect(component.catalogState()).toBe('ready'); // the page does not claim the catalog failed
      expect(component.catalog()).not.toBeNull();
    });

    it('with no notice, Refresh reads only the list (the catalog is not read on every refresh)', async () => {
      await boot([slack]);
      component.loadChannels();
      http.expectOne(BASE).flush(listed([slack]));
      expect(open(CATALOG_URL).length).toBe(0);
    });

    it('a save while the catalog says unavailable re-reads it once; when it now says available the notice goes', async () => {
      await boot([slack], unavailable());
      component.cipherMissing.set(true);
      expect(component.cipherNotice()).toBe(true);
      component.openCreate();
      afterClose.next(apiChannel('slack', { id: 'new', createdBy: ME }));
      await settle();
      expect(component.cipherMissing()).toBe(false); // a save went through: the notice of an earlier 503 is stale at once
      expect(component.cipherNotice()).toBe(true); // the catalog's own word stands until it is read again
      const reads = open(CATALOG_URL);
      expect(reads.length).toBe(1);
      reads[0].flush(catalogWire());
      await settle();
      expect(component.catalog()!.secretStorageAvailable).toBe(true);
      expect(component.cipherNotice()).toBe(false);
    });

    it('a save with the catalog available reads no catalog (nothing to reconcile)', async () => {
      await boot([slack]);
      component.openCreate();
      afterClose.next(apiChannel('slack', { id: 'new', createdBy: ME }));
      await settle();
      expect(open(CATALOG_URL).length).toBe(0);
    });
  });

  describe('a list answer that was asked for BEFORE a local change (QA-7, fixed in S7c-3)', () => {
    const reads = (): TestRequest[] => http.match(BASE);
    const logged = { delivered: true, outcome: 'delivered', latencyMs: 5, logged: true };

    it('a quiet refresh in flight when a delete completes is cancelled by the switch, so its answer can never be drawn; the fresh read is the truth', async () => {
      await boot([slack, pagerduty]);
      component.runTest(slack);
      http.expectOne(`${BASE}/c-slack/test`).flush(logged);
      await settle();
      // the list the page asked for after the logged test send is still in flight (taken out of the controller: we keep the handle)
      const inFlight = http.match(BASE);
      expect(inFlight.length).toBe(1);
      expect(inFlight[0].cancelled).toBe(false);
      (component as unknown as { doDelete(c: ClusterChannel): void }).doDelete(pagerduty);
      http.expectOne(`${BASE}/c-pd`).flush(null, { status: 204, statusText: 'No Content' });
      await settle();
      expect(inFlight[0].cancelled).toBe(true);
      http.match(BASE).forEach((r) => r.flush(listed([slack])));
      await settle();
      expect(component.channels().map((c) => c.id)).toEqual(['c-slack']);
    });

    it('a quiet refresh in flight when a create completes is cancelled and the created channel stays', async () => {
      await boot([slack]);
      component.runTest(slack);
      http.expectOne(`${BASE}/c-slack/test`).flush(logged);
      await settle();
      const inFlight = http.match(BASE);
      expect(inFlight.length).toBe(1);
      component.openCreate();
      afterClose.next(pagerduty);
      await settle();
      expect(inFlight[0].cancelled).toBe(true);
      expect(component.channels().map((c) => c.id)).toEqual(['c-slack', 'c-pd']);
      http.match(BASE).forEach((r) => r.flush(listed([slack, pagerduty]))); // the fresh read sees it
      await settle();
      expect(component.channels().map((c) => c.id)).toEqual(['c-slack', 'c-pd']);
    });

    it('a quiet refresh in flight when an edit completes is cancelled and the edited channel stays', async () => {
      await boot([slack]);
      component.runTest(slack);
      http.expectOne(`${BASE}/c-slack/test`).flush(logged);
      await settle();
      const inFlight = http.match(BASE);
      component.openEdit(slack);
      afterClose.next({ ...slack, displayName: 'Renamed', version: 2 });
      await settle();
      expect(inFlight[0].cancelled).toBe(true);
      expect(component.channels()[0].displayName).toBe('Renamed');
      http.match(BASE).forEach((r) => r.flush(listed([{ ...slack, displayName: 'Renamed', version: 2 }])));
      await settle();
      expect(component.channels()[0].displayName).toBe('Renamed');
    });

    it('with NO read in flight a delete or a create asks for nothing (the local change is the truth: no extra request)', async () => {
      await boot([slack, pagerduty]);
      (component as unknown as { doDelete(c: ClusterChannel): void }).doDelete(pagerduty);
      http.expectOne(`${BASE}/c-pd`).flush(null, { status: 204, statusText: 'No Content' });
      await settle();
      expect(reads().length).toBe(0);
      component.openCreate();
      afterClose.next(pagerduty);
      await settle();
      expect(reads().length).toBe(0);
    });

    it('a quiet refresh with no local change is applied as before (the last delivery shows)', async () => {
      await boot([slack]);
      component.runTest(slack);
      http.expectOne(`${BASE}/c-slack/test`).flush(logged);
      await settle();
      const withLast = { ...slack, lastDelivery: { at: '2026-12-03T10:00:00Z', outcome: 'delivered', severity: 'warning', origin: 'test', latencyMs: 5, httpClass: 2 } } as ClusterChannel;
      http.match(BASE).forEach((r) => r.flush([withLast]));
      await settle();
      expect(component.channels()[0].lastDelivery?.outcome).toBe('delivered');
    });

    it('a LOUD read (Refresh, the spinner up) that a local change cancels stays loud: the spinner ends with the fresh answer, an error from it is shown', async () => {
      await boot([slack, pagerduty]);
      component.loadChannels(); // Refresh
      expect(component.loading()).toBe(true);
      const first = http.match(BASE);
      (component as unknown as { doDelete(c: ClusterChannel): void }).doDelete(pagerduty);
      http.expectOne(`${BASE}/c-pd`).flush(null, { status: 204, statusText: 'No Content' });
      await settle();
      expect(first[0].cancelled).toBe(true);
      expect(component.loading()).toBe(true);
      http.match(BASE).forEach((r) => r.flush({ error: 'x' }, { status: 500, statusText: 'x' }));
      await settle();
      expect(component.loading()).toBe(false);
      expect(component.error()).not.toBeNull(); // a loud read reports its failure
    });

    it('a quiet refresh asked while a loud read is out becomes the loud read again (it does not cancel the spinner into nothing)', async () => {
      await boot([slack]);
      component.loadChannels();
      component.refreshQuietly();
      const all = http.match(BASE);
      expect(all.filter((r) => !r.cancelled).length).toBe(1);
      all.filter((r) => !r.cancelled).forEach((r) => r.flush(listed([slack])));
      await settle();
      expect(component.loading()).toBe(false);
      expect(component.loaded()).toBe(true);
    });

    it('a FAILED quiet refresh leaves what is shown and raises no banner', async () => {
      await boot([slack]);
      component.refreshQuietly();
      http.match(BASE).forEach((r) => r.flush({ error: 'x' }, { status: 500, statusText: 'x' }));
      await settle();
      expect(component.channels().map((c) => c.id)).toEqual(['c-slack']);
      expect(component.error()).toBeNull();
    });

    it('a read in flight when the cluster changes is cancelled and its answer is never drawn under the new cluster', async () => {
      await boot([slack]);
      component.refreshQuietly();
      const inFlight = http.match(BASE);
      fixture.componentRef.setInput('clusterId', 'cluster-2');
      fixture.detectChanges();
      await settle();
      expect(inFlight[0].cancelled).toBe(true);
      expect(component.channels()).toEqual([]);
      http.match('/api/clusters/cluster-2/my-role').forEach((r) => r.flush(OWNER));
      await settle();
      http.match('/api/clusters/cluster-2/notification-channels').forEach((r) => r.flush([]));
      http.match('/api/clusters/cluster-2/notification-channel-kinds').forEach((r) => r.flush(catalogWire()));
      http.match('/api/clusters/cluster-2/members').forEach((r) => r.flush([]));
      await settle();
      expect(component.channels()).toEqual([]);
    });
  });

  describe('Esc, the close button and Cancel while a save is in flight (QA-8, fixed in S7c-3)', () => {
    const createConfig = (): { nzOnCancel: (form: unknown) => unknown } => {
      const create = (component as unknown as { modal: { create: ReturnType<typeof vi.fn> } }).modal.create;
      return create.mock.calls[0][0] as { nzOnCancel: (form: unknown) => unknown };
    };

    it('the dialog asks the form: nzOnCancel answers false (stay open) while the form is saving and undefined (close) when it is not', async () => {
      await boot([slack]);
      component.openCreate();
      const cancel = createConfig().nzOnCancel;
      // (S7c-4: the question is `mayClose()`, which is false while saving and true again after the stall, QA3-7)
      const staying = { saving: () => true, stalled: () => false, mayClose: () => false, abandon: vi.fn() };
      expect(cancel(staying)).toBe(false);
      expect(staying.abandon).not.toHaveBeenCalled(); // a refused close leaves nothing unknown
      // `undefined` closes with no result; `true` would close with a truthy result that onSaved reads as a channel
      const leaving = { saving: () => false, stalled: () => false, mayClose: () => true, abandon: vi.fn() };
      expect(cancel(leaving)).toBeUndefined();
      expect(leaving.abandon).toHaveBeenCalledTimes(1); // a close that goes through tells the form it is being left
    });
  });

  describe('survivors of the first round of plants', () => {
    it('Add stays off until the LIST has answered, even when the catalog is already there (it needs the limit)', async () => {
      await create();
      fixture.detectChanges();
      http.expectOne(`/api/clusters/${CLUSTER}/my-role`).flush(OWNER);
      await settle();
      open(CATALOG_URL).forEach((r) => r.flush(catalogWire()));
      await settle();
      const add = (): HTMLButtonElement => (fixture.nativeElement as HTMLElement).querySelector('[data-testid="channels-add"]') as HTMLButtonElement;
      expect(component.catalog()).not.toBeNull();
      expect(add().disabled).toBe(true);
      http.expectOne(BASE).flush(listed([slack]));
      http.match(`/api/clusters/${CLUSTER}/members`).forEach((m) => m.flush([]));
      await settle();
      expect(add().disabled).toBe(false);
    });

    it('the log shows the clear severity as Clear and a severity word it does not know as Other', async () => {
      await boot(
        [slack],
        catalogWire(),
        [delivery({ id: 2, severity: 'clear', channelId: 'c-slack' }), delivery({ id: 1, severity: 'bogus', channelId: 'c-slack' })],
      );
      const cells = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('[data-testid="log-row"]')).map((r) => r.querySelectorAll('td')[3].textContent!.trim());
      expect(cells).toEqual(['Clear', 'Other']);
    });
  });

  describe('double actions', () => {
    it('a second Test press while the first is in flight sends nothing; the confirm path cannot send twice either', async () => {
      await boot([slack, pagerduty]);
      component.requestTest(slack);
      component.requestTest(slack);
      expect(http.match(`${BASE}/c-slack/test`).length).toBe(1);
    });
  });

  describe('the delivery log claims no more than the cursor knows (F-3 of S7d-1)', () => {
    it('a Newer answer with no row never says "this is the newest page"; it says nothing was found and offers the re-read', async () => {
      const rows = Array.from({ length: 50 }, (_, i) => delivery({ id: 100 - i, channelId: 'c-slack' }));
      await boot([slack], catalogWire(), rows);
      const log = (fixture.nativeElement as HTMLElement).querySelector('app-channel-delivery-log')!;
      const older = log.querySelector<HTMLButtonElement>('[data-testid="log-older"]')!;
      older.click();
      await settle();
      http.expectOne((r) => r.url === HISTORY_URL && r.params.get('before') === '51').flush(
        Array.from({ length: 50 }, (_, i) => delivery({ id: 50 - i, channelId: 'c-slack' })),
      );
      await settle();
      log.querySelector<HTMLButtonElement>('[data-testid="log-newer"]')!.click();
      await settle();
      http.expectOne((r) => r.url === HISTORY_URL && r.params.get('after') === '50').flush([]);
      await settle();
      const live = log.querySelector('[data-testid="log-live"]')!.textContent!;
      expect(live).not.toMatch(/this is the newest/i);
      expect(live).toMatch(/refresh/i);
    });
  });
});
