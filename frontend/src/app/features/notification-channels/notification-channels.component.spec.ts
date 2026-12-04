import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, signal } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting, TestRequest } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { Subject } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { ModalOptions, NzModalService } from 'ng-zorro-antd/modal';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { NotificationChannelsComponent } from './notification-channels.component';
import { ChannelFormComponent, ChannelFormData } from './channel-form.component';
import { AuthService } from '../../core/auth/auth.service';
import { ChannelDelivery, ChannelLastDelivery, ClusterChannel } from '../../core/models/notification-channel.model';
import { MyRole } from '../../core/utils/server-roles';
import { CANARY, TEST_CATALOG, apiChannel, catalogWire, delivery, lastDelivery } from './testing/channel-fixtures.testing';
import en from '../../../../public/assets/i18n/en.json';

/**
 * VEZHA-208 S7c: the page. Real services over HttpTestingController (the paths are the contract's),
 * the real en.json, the modal service spied. The role matrix is the contract's role table.
 */
describe('NotificationChannelsComponent (VEZHA-208 S7c)', () => {
  const CLUSTER = 'cluster-1';
  const ME = 'user-1';
  const BASE = `/api/clusters/${CLUSTER}/notification-channels`;

  let fixture: ComponentFixture<NotificationChannelsComponent>;
  let component: NotificationChannelsComponent;
  let http: HttpTestingController;
  let message: { success: ReturnType<typeof vi.fn>; error: ReturnType<typeof vi.fn> };
  let modalCreate: ReturnType<typeof vi.fn>;
  let modalConfirm: ReturnType<typeof vi.fn>;
  let afterClose: Subject<ClusterChannel | null>;

  const OWNER: MyRole = { role: 'Owner', isPlatformAdmin: false };
  const ADMIN: MyRole = { role: 'Admin', isPlatformAdmin: false };
  const MANAGER: MyRole = { role: 'Manager', isPlatformAdmin: false };
  const VIEWER: MyRole = { role: 'Viewer', isPlatformAdmin: false };
  const PLATFORM_ADMIN: MyRole = { role: null, isPlatformAdmin: true };

  const slack = apiChannel('slack', { id: 'c-slack', displayName: 'Slack ops', createdBy: ME });
  const ntfy = apiChannel('ntfy', { id: 'c-ntfy', displayName: null, createdBy: 'user-2', enabled: false, minSeverity: 'critical' });
  const pagerduty = apiChannel('pagerduty', { id: 'c-pd', displayName: 'On call', createdBy: null });

  async function create(): Promise<void> {
    message = { success: vi.fn(), error: vi.fn() };
    await TestBed.configureTestingModule({
      imports: [NotificationChannelsComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        { provide: NzMessageService, useValue: message },
        { provide: AuthService, useValue: { currentUser: signal({ id: ME, email: 'me@example.org', name: 'Me', isPlatformAdmin: false }) } },
      ],
    }).compileComponents();
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', en);
    translate.use('en');
    http = TestBed.inject(HttpTestingController);
    fixture = TestBed.createComponent(NotificationChannelsComponent);
    component = fixture.componentInstance;
    // the modal service the component itself uses
    const modal = (component as unknown as { modal: NzModalService }).modal;
    afterClose = new Subject();
    modalCreate = vi.fn(() => ({ afterClose, close: vi.fn(), getElement: () => null }));
    modalConfirm = vi.fn();
    (modal as unknown as Record<string, unknown>)['create'] = modalCreate;
    (modal as unknown as Record<string, unknown>)['confirm'] = modalConfirm;
    fixture.componentRef.setInput('clusterId', CLUSTER);
  }

  const el = (): HTMLElement => fixture.nativeElement as HTMLElement;
  const q = (id: string): HTMLElement | null => el().querySelector(`[data-testid="${id}"]`);
  const rowOf = (id: string): HTMLElement | null => el().querySelector(`[data-channel-id="${id}"]`);
  const inRow = (id: string, testId: string): HTMLElement | null => rowOf(id)?.querySelector(`[data-testid="${testId}"]`) ?? null;

  async function settle(): Promise<void> {
    for (let i = 0; i < 3; i++) {
      fixture.detectChanges();
      await fixture.whenStable();
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
    fixture.detectChanges();
  }

  const CATALOG_URL = `/api/clusters/${CLUSTER}/notification-channel-kinds`;
  const HISTORY_URL = `/api/clusters/${CLUSTER}/notification-deliveries`;

  /** The open (not cancelled) requests for a route of a cluster. */
  const open = (url: string): TestRequest[] => http.match((r) => r.url === url).filter((r) => !r.cancelled);

  /** The open catalog request(s) of the page. */
  const catalogRequests = (): TestRequest[] => open(CATALOG_URL);

  /** The open history requests of the page (the log component asks for the newest page when it appears). */
  const historyRequests = (): TestRequest[] => open(HISTORY_URL);

  /** A catalog answer that is a refusal. */
  interface CatalogRefusal {
    refuse: { status: number; body?: unknown; headers?: Record<string, string> };
  }
  const isRefusal = (a: unknown): a is CatalogRefusal => typeof a === 'object' && a !== null && 'refuse' in a;

  /** Answers what the page asked for besides the list: the catalog (as given, or refused), and the first page of the history. */
  async function answerRest(history: ChannelDelivery[] = [], catalog: unknown = catalogWire()): Promise<void> {
    catalogRequests().forEach((r) =>
      isRefusal(catalog)
        ? r.flush(catalog.refuse.body ?? { error: 'x' }, { status: catalog.refuse.status, statusText: 'x', headers: catalog.refuse.headers })
        : r.flush(catalog as Record<string, unknown>),
    );
    historyRequests().forEach((r) => r.flush(history));
    await settle();
  }

  /** The channels as the list route answers them: every item carries `lastDelivery` (null when nothing was sent). */
  const listed = (channels: ClusterChannel[], last: Record<string, ChannelLastDelivery | null> = {}): ClusterChannel[] =>
    channels.map((c) => ({ ...c, lastDelivery: last[c.id] ?? null }));

  /** Opens the page as `me` with `channels`; answers my-role, the list, the catalog, the members and the first history page. */
  async function boot(
    me: MyRole | { status: number },
    channels: ClusterChannel[] = [slack, ntfy, pagerduty],
    last: Record<string, ChannelLastDelivery | null> = {},
    catalog: unknown = catalogWire(),
  ): Promise<void> {
    await create();
    fixture.detectChanges();
    const role = http.expectOne(`/api/clusters/${CLUSTER}/my-role`);
    if ('status' in me) role.flush({ error: 'x' }, { status: me.status, statusText: 'x' });
    else role.flush(me);
    await settle();
    const list = http.match(BASE);
    if (list.length === 0) return;
    list[0].flush(listed(channels, last));
    const members = http.match(`/api/clusters/${CLUSTER}/members`);
    members.forEach((m) => m.flush([{ userId: 'user-2', email: 'two@example.org', name: 'Two', role: 'Manager', createdAt: '2030-01-01T00:00:00Z' }]));
    await settle();
    await answerRest([], catalog);
  }

  afterEach(() => {
    // a test that drove the requests by hand leaves the catalog and the first history page unanswered: they are not its subject
    catalogRequests().forEach((r) => r.flush(catalogWire()));
    historyRequests().forEach((r) => r.flush([]));
    http.verify();
  });

  // ---------------------------------------------------------------------------------------------
  describe('who sees what (the contract\'s role table)', () => {
    it('Owner and Admin: list, create, and test, edit and delete every channel', async () => {
      for (const me of [OWNER, ADMIN]) {
        TestBed.resetTestingModule();
        await boot(me);
        expect(q('channels-add')).not.toBeNull();
        for (const c of [slack, ntfy, pagerduty]) {
          expect(inRow(c.id, 'channel-test'), `${me.role} test ${c.kind}`).not.toBeNull();
          expect(inRow(c.id, 'channel-edit'), `${me.role} edit ${c.kind}`).not.toBeNull();
          expect(inRow(c.id, 'channel-delete'), `${me.role} delete ${c.kind}`).not.toBeNull();
          expect(inRow(c.id, 'channel-log')).not.toBeNull();
        }
      }
    });

    it('a platform admin who is not a member ranks as Owner', async () => {
      await boot(PLATFORM_ADMIN);
      expect(q('channels-add')).not.toBeNull();
      expect(inRow(ntfy.id, 'channel-delete')).not.toBeNull();
    });

    it('a legacy grant holder (my-role answers 403) ranks as Owner', async () => {
      await boot({ status: 403 });
      expect(q('channels-add')).not.toBeNull();
      expect(inRow(ntfy.id, 'channel-edit')).not.toBeNull();
      expect(q('channels-role-refused')).toBeNull();
    });

    it('Manager: lists and creates, changes only the channel it created (a null creator is an Admin\'s)', async () => {
      await boot(MANAGER);
      expect(q('channels-add')).not.toBeNull();
      // its own
      for (const t of ['channel-test', 'channel-edit', 'channel-delete']) expect(inRow(slack.id, t), t).not.toBeNull();
      // another user's, and one whose creator's account is gone
      for (const id of [ntfy.id, pagerduty.id]) {
        for (const t of ['channel-test', 'channel-edit', 'channel-delete']) expect(inRow(id, t), `${id} ${t}`).toBeNull();
        expect(inRow(id, 'channel-log'), id).not.toBeNull();
      }
    });

    it('Viewer: sees only a message, and no request but the role is made', async () => {
      await create();
      fixture.detectChanges();
      http.expectOne(`/api/clusters/${CLUSTER}/my-role`).flush(VIEWER);
      await settle();
      // not the list, not the members, not a log: nothing (a Viewer would only get the 403)
      http.expectNone(() => true);
      expect(q('channels-role-refused')?.textContent).toContain('managed by the Owners, Admins and Managers');
      expect(q('channels-add')).toBeNull();
      expect(q('channels-table')).toBeNull();
    });

    it('a role that cannot be read is an error with a retry, not a guess; retrying asks again', async () => {
      await boot({ status: 500 });
      expect(q('channels-role-failed')).not.toBeNull();
      expect(q('channels-add')).toBeNull();
      expect(q('channels-table')).toBeNull();
      (q('channels-role-retry') as HTMLButtonElement).click();
      await settle();
      http.expectOne(`/api/clusters/${CLUSTER}/my-role`).flush(OWNER);
      await settle();
      http.expectOne(BASE).flush([]);
      http.match(`/api/clusters/${CLUSTER}/members`).forEach((r) => r.flush([]));
      await settle();
      expect(q('channels-role-failed')).toBeNull();
      expect(q('channels-add')).not.toBeNull();
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('the list', () => {
    it('shows kind, name, status, minimum severity, last delivery and creator for each channel', async () => {
      await boot(OWNER, [slack, ntfy, pagerduty], {
        'c-slack': lastDelivery({ outcome: 'delivered', at: '2030-05-06T07:08:09Z' }),
        'c-ntfy': lastDelivery({ outcome: 'unauthorized', httpClass: 4 }),
        'c-pd': null,
      });
      const cells = (id: string): string[] =>
        Array.from(rowOf(id)!.querySelectorAll('td')).map((c) => c.textContent!.replace(/\s+/g, ' ').trim());
      const s = cells('c-slack');
      expect(s[0]).toBe('Slack');
      expect(s[1]).toBe('Slack ops');
      expect(s[2]).toBe('Enabled');
      expect(s[3]).toBe('Warning');
      expect(s[4]).toContain('Delivered');
      expect(s[4]).toMatch(/2030-05-0\d \d\d:\d\d:09/);
      expect(s[5]).toBe('You');
      const n = cells('c-ntfy');
      expect(n[0]).toBe('ntfy');
      expect(n[1]).toBe('—');
      expect(n[2]).toBe('Disabled');
      expect(n[3]).toBe('Critical');
      expect(n[4]).toContain('Credentials refused');
      expect(n[4]).toContain('4xx'); // the status class of the failure
      expect(n[5]).toBe('Two'); // from the members list
      const p = cells('c-pd');
      expect(p[4]).toContain('No deliveries yet');
      expect(p[5]).toBe('Account removed');
    });

    it('shows a short id for a creator it cannot name when the members list cannot be read', async () => {
      await create();
      fixture.detectChanges();
      http.expectOne(`/api/clusters/${CLUSTER}/my-role`).flush(OWNER);
      await settle();
      http.expectOne(BASE).flush(listed([ntfy]));
      http.expectOne(`/api/clusters/${CLUSTER}/members`).flush({ error: 'x' }, { status: 403, statusText: 'Forbidden' });
      await settle();
      expect(inRow('c-ntfy', 'channel-creator')?.textContent?.trim()).toBe('user-2');
      expect(q('channels-table')).not.toBeNull();
    });

    describe('the last delivery of each channel (S7d-1: a field of the list answer)', () => {
      it('costs no request of its own: a list of 50 channels is ONE list request, then the catalog and the first history page', async () => {
        const many = Array.from({ length: 50 }, (_, i) => apiChannel('slack', { id: `c${i}`, displayName: `n${i}` }));
        await create();
        fixture.detectChanges();
        http.expectOne(`/api/clusters/${CLUSTER}/my-role`).flush(OWNER);
        await settle();
        http.expectOne(BASE).flush(listed(many, { c3: lastDelivery() }));
        http.match(`/api/clusters/${CLUSTER}/members`).forEach((r) => r.flush([]));
        await settle();
        // no per-channel history read, however many channels
        http.expectNone((r) => /\/notification-channels\/[^/]+\/deliveries/.test(r.url));
        expect(historyRequests().length).toBe(1); // the one cluster-wide first page of the log
        expect(rowOf('c3')?.querySelector('[data-testid="channel-last-outcome"]')).not.toBeNull();
        expect(inRow('c4', 'channel-last')?.textContent).toContain('No deliveries yet');
      });

      it('shows the outcome, the time, a "(test)" mark for a test send and the status class of a failure', async () => {
        await boot(OWNER, [slack, ntfy, pagerduty], {
          'c-slack': lastDelivery({ outcome: 'delivered', origin: 'alert', httpClass: null, at: '2030-05-06T07:08:09Z' }),
          'c-ntfy': lastDelivery({ outcome: 'rate_limited', origin: 'test', httpClass: 4 }),
        });
        const slackLast = inRow('c-slack', 'channel-last')!;
        expect(slackLast.querySelector('[data-testid="channel-last-outcome"]')?.textContent?.trim()).toBe('Delivered');
        expect(slackLast.querySelector('[data-testid="channel-last-at"]')?.textContent).toMatch(/2030-05-0\d \d\d:\d\d:09/);
        expect(slackLast.querySelector('[data-testid="channel-last-test"]')).toBeNull(); // an alert's attempt is not marked
        expect(slackLast.querySelector('[data-testid="channel-last-status"]')).toBeNull(); // a success has no status class
        const ntfyLast = inRow('c-ntfy', 'channel-last')!;
        expect(ntfyLast.querySelector('[data-testid="channel-last-outcome"]')?.textContent?.trim()).toBe('Rate limited by the destination');
        expect(ntfyLast.querySelector('[data-testid="channel-last-test"]')?.textContent?.trim()).toBe('(test)');
        expect(ntfyLast.querySelector('[data-testid="channel-last-status"]')?.textContent?.trim()).toBe('4xx');
        expect(inRow('c-pd', 'channel-last')?.querySelector('[data-testid="channel-last-none"]')?.textContent).toContain('No deliveries yet');
      });

      it('an outcome word it does not know is shown as "Other", and a status class outside 1..5 is not shown', async () => {
        await boot(OWNER, [slack], { 'c-slack': lastDelivery({ outcome: 'something_new', httpClass: 9 }) });
        const cell = inRow('c-slack', 'channel-last')!;
        expect(cell.querySelector('[data-testid="channel-last-outcome"]')?.textContent?.trim()).toBe('Other');
        expect(cell.querySelector('[data-testid="channel-last-status"]')).toBeNull();
      });

      it('shows what the summary holds and nothing the server did not send (no error text, actor or dedupe key in the cell)', async () => {
        const hostile = { ...lastDelivery(), errorText: `x ${CANARY}`, actorId: CANARY, dedupeKey: CANARY } as ChannelLastDelivery;
        await boot(OWNER, [slack], { 'c-slack': hostile });
        expect(el().innerHTML).not.toContain(CANARY);
      });

      it('a channel whose list answer has no lastDelivery field at all reads as "none" (an older server)', async () => {
        await create();
        fixture.detectChanges();
        http.expectOne(`/api/clusters/${CLUSTER}/my-role`).flush(OWNER);
        await settle();
        http.expectOne(BASE).flush([slack]); // not through listed(): no lastDelivery key
        http.match(`/api/clusters/${CLUSTER}/members`).forEach((r) => r.flush([]));
        await settle();
        expect(inRow('c-slack', 'channel-last')?.textContent).toContain('No deliveries yet');
      });
    });

    it('Refresh reads the list again (the last deliveries are fresh), without hiding the table', async () => {
      await boot(OWNER, [slack], { 'c-slack': null });
      (q('channels-refresh') as HTMLButtonElement).click();
      await settle();
      expect(q('channels-table')).not.toBeNull(); // the table stays while the list is read again
      http.expectOne(BASE).flush(listed([slack], { 'c-slack': lastDelivery({ outcome: 'timeout' }) }));
      await settle();
      expect(inRow('c-slack', 'channel-last')?.textContent).toContain('Timed out');
    });

    it('shows no secret and no placeholder: the list holds none', async () => {
      await boot(OWNER);
      expect(el().innerHTML).not.toContain('********');
      expect(el().textContent).not.toContain('hooks.slack.com');
      expect(el().textContent).not.toContain('https://');
    });

    it('an empty cluster shows the empty state and the add button', async () => {
      await boot(OWNER, []);
      expect(el().textContent).toContain('No notification channels yet');
      expect(q('channels-add')).not.toBeNull();
      expect(q('channels-table')).toBeNull();
    });

    it('at 50 channels the add button is disabled and the page says why', async () => {
      const fifty = Array.from({ length: 50 }, (_, i) => apiChannel('slack', { id: `c${i}` }));
      await boot(OWNER, fifty);
      expect((q('channels-add') as HTMLButtonElement).disabled).toBe(true);
      expect(q('channels-limit')?.textContent).toContain('(50)');
    });

    it('a failed list says why in the page\'s words, offers a retry, and keeps no stale rows', async () => {
      await create();
      fixture.detectChanges();
      http.expectOne(`/api/clusters/${CLUSTER}/my-role`).flush(MANAGER);
      await settle();
      http.expectOne(BASE).flush({ error: `x ${CANARY}`, code: '0x00110002' }, { status: 403, statusText: 'Forbidden' });
      http.match(`/api/clusters/${CLUSTER}/members`).forEach((r) => r.flush([]));
      await settle();
      expect(q('channels-error')?.getAttribute('data-kind')).toBe('roleRefused');
      expect(el().innerHTML).not.toContain(CANARY);
      (q('channels-reload') as HTMLButtonElement).click();
      await settle();
      http.expectOne(BASE).flush(listed([slack]));
      await settle();
      expect(q('channels-error')).toBeNull();
      expect(rowOf('c-slack')).not.toBeNull();
    });

    it('a 503 with Retry-After says when to try again', async () => {
      await create();
      fixture.detectChanges();
      http.expectOne(`/api/clusters/${CLUSTER}/my-role`).flush(OWNER);
      await settle();
      http.expectOne(BASE).flush({ error: 'x', code: '0x00090001' }, { status: 503, statusText: 'x', headers: { 'Retry-After': '5' } });
      http.match(`/api/clusters/${CLUSTER}/members`).forEach((r) => r.flush([]));
      await settle();
      expect(q('channels-error')?.textContent).toContain('5 s');
    });

    it('503 0x00110017 is an administrator notice: the server has no key for the secrets', async () => {
      await create();
      fixture.detectChanges();
      http.expectOne(`/api/clusters/${CLUSTER}/my-role`).flush(OWNER);
      await settle();
      http.expectOne(BASE).flush({ error: 'x', code: '0x00110017' }, { status: 503, statusText: 'x' });
      http.match(`/api/clusters/${CLUSTER}/members`).forEach((r) => r.flush([]));
      await settle();
      const box = q('channels-cipher')!;
      expect(box.getAttribute('role')).toBe('alert');
      expect(box.textContent).toContain('Secret storage is not configured on this server');
      expect(box.textContent).toContain('administrator');
      // not also shown as a generic error with a retry
      expect(q('channels-error')).toBeNull();
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('the server\'s catalog (S7d-1): kinds, limits and the cipher fact are read, not copied', () => {
    it('asks for the catalog of the cluster after the role says the page is for this user, once', async () => {
      await boot(OWNER);
      expect(component.catalogState()).toBe('ready');
      expect(component.catalog()).toEqual(TEST_CATALOG);
    });

    it('the Add button waits for the catalog: the form is generated from it', async () => {
      await create();
      fixture.detectChanges();
      http.expectOne(`/api/clusters/${CLUSTER}/my-role`).flush(OWNER);
      await settle();
      http.expectOne(BASE).flush(listed([slack]));
      http.match(`/api/clusters/${CLUSTER}/members`).forEach((r) => r.flush([]));
      await settle();
      expect(component.catalogState()).toBe('loading');
      expect((q('channels-add') as HTMLButtonElement).disabled).toBe(true);
      component.openCreate();
      expect(modalCreate).not.toHaveBeenCalled(); // and the method refuses too
      catalogRequests().forEach((r) => r.flush(catalogWire()));
      await settle();
      expect((q('channels-add') as HTMLButtonElement).disabled).toBe(false);
    });

    it('names the kinds with the server\'s labels (a catalog change shows without a release of the page)', async () => {
      const wire = catalogWire();
      wire.kinds.find((k) => k.kind === 'slack')!.label = 'Slack (renamed by the server)';
      await boot(OWNER, [slack], {}, wire);
      expect(rowOf('c-slack')?.querySelector('.kind-label')?.textContent).toBe('Slack (renamed by the server)');
    });

    it('shows the kind id while there is no catalog, and a generic icon for a kind it has no icon for', async () => {
      await boot(OWNER, [slack, apiChannel('slack', { id: 'c-new', kind: 'signal', displayName: null })], {}, { refuse: { status: 503 } });
      expect(rowOf('c-slack')?.querySelector('.kind-label')?.textContent).toBe('slack');
      expect(rowOf('c-new')?.querySelector('.kind-label')?.textContent).toBe('signal');
      expect(component.kindIcon(component.channels().find((c) => c.id === 'c-new')!)).toBe('notification');
      expect(component.kindIcon(component.channels().find((c) => c.id === 'c-slack')!)).toBe('message');
    });

    it('takes the limit of channels per cluster from the catalog (not a number of the page)', async () => {
      const wire = catalogWire();
      wire.limits.maxChannelsPerCluster = 2;
      await boot(OWNER, [slack, ntfy], {}, wire);
      expect((q('channels-add') as HTMLButtonElement).disabled).toBe(true);
      expect(q('channels-limit')?.textContent).toContain('(2)');
      TestBed.resetTestingModule();
      await boot(OWNER, [slack, ntfy]); // the recorded catalog says 50: the same two channels are far below it
      expect((q('channels-add') as HTMLButtonElement).disabled).toBe(false);
      expect(q('channels-limit')).toBeNull();
    });

    it('a channel of a kind the catalog does not list is shown, without Edit, but can be tested and deleted', async () => {
      const wire = catalogWire();
      wire.kinds = wire.kinds.filter((k) => k.kind !== 'ntfy');
      await boot(OWNER, [slack, ntfy], {}, wire);
      expect(inRow('c-ntfy', 'channel-edit')).toBeNull();
      expect(inRow('c-ntfy', 'channel-test')).not.toBeNull();
      expect(inRow('c-slack', 'channel-edit')).not.toBeNull();
    });

    describe('when it cannot be read', () => {
      it('says so in the page\'s words, keeps the list, offers a retry, and the Add and Edit buttons are not usable', async () => {
        await boot(OWNER, [slack], {}, { refuse: { status: 503, headers: { 'Retry-After': '5' }, body: { error: `x ${CANARY}`, code: '0x00090001' } } });
        const box = q('channels-catalog-failed')!;
        expect(box.getAttribute('role')).toBe('alert');
        expect(box.textContent).toContain('could not be loaded');
        expect(box.getAttribute('data-kind')).toBe('unavailable');
        expect(el().innerHTML).not.toContain(CANARY);
        expect(q('channels-table')).not.toBeNull(); // the list stays
        expect((q('channels-add') as HTMLButtonElement).disabled).toBe(true);
        expect(inRow('c-slack', 'channel-edit')).toBeNull();
        expect(q('channels-cipher')).toBeNull(); // not mistaken for the cipher notice
        component.openCreate();
        expect(modalCreate).not.toHaveBeenCalled();
      });

      it('Try again asks again, and a good answer brings the form back and removes the notice', async () => {
        await boot(OWNER, [slack], {}, { refuse: { status: 503 } });
        (q('channels-catalog-retry') as HTMLButtonElement).click();
        await settle();
        expect(component.catalogState()).toBe('loading');
        catalogRequests().forEach((r) => r.flush(catalogWire()));
        await settle();
        expect(q('channels-catalog-failed')).toBeNull();
        expect((q('channels-add') as HTMLButtonElement).disabled).toBe(false);
        expect(inRow('c-slack', 'channel-edit')).not.toBeNull();
      });

      it('a 403 or a 404 is said in the page\'s words too (the role changed, the cluster is gone)', async () => {
        for (const [status, kind] of [[403, 'roleRefused'], [404, 'clusterNotFound']] as [number, string][]) {
          TestBed.resetTestingModule();
          await boot(OWNER, [slack], {}, { refuse: { status, body: { error: 'x', code: status === 403 ? '0x00110002' : '0x00110001' } } });
          expect(q('channels-catalog-failed')?.getAttribute('data-kind'), String(status)).toBe(kind);
        }
      });

      it('a 200 answer that is not a catalog is the same notice (never a form drawn from half of one)', async () => {
        await boot(OWNER, [slack], {}, { kinds: [] });
        expect(component.catalogState()).toBe('failed');
        expect(q('channels-catalog-failed')).not.toBeNull();
        expect((q('channels-add') as HTMLButtonElement).disabled).toBe(true);
      });
    });

    describe('secretStorage.available = false (the administrator notice BEFORE the first save)', () => {
      const noKey = (): ReturnType<typeof catalogWire> => {
        const wire = catalogWire();
        wire.secretStorage.available = false;
        return wire;
      };

      it('shows the notice as soon as the page is read, in words that tell an administrator what to do, not as an error', async () => {
        await boot(OWNER, [slack], {}, noKey());
        const box = q('channels-cipher')!;
        expect(box.getAttribute('role')).toBe('alert');
        expect(box.textContent).toContain('Secret storage is not configured on this server');
        expect(box.textContent).toContain('administrator');
        expect(box.textContent).toContain('VEZHA_SECRET_KEYS_FILE');
        expect(q('channels-error')).toBeNull();
        expect(q('channels-catalog-failed')).toBeNull();
      });

      it('the list and the Add button still work (a rolling restart can disagree with the catalog), and the dialog is told', async () => {
        await boot(OWNER, [slack], {}, noKey());
        expect(rowOf('c-slack')).not.toBeNull();
        expect((q('channels-add') as HTMLButtonElement).disabled).toBe(false);
        (q('channels-add') as HTMLButtonElement).click();
        expect((modalCreate.mock.lastCall![0] as ModalOptions).nzData).toMatchObject({ catalog: { secretStorageAvailable: false } });
      });

      it('is not shown when the server holds a key', async () => {
        await boot(OWNER, [slack]);
        expect(q('channels-cipher')).toBeNull();
      });

      it('a 503 0x00110017 from a save in the dialog raises the same notice on the page (the catalog said the key was there)', async () => {
        await boot(OWNER, [slack]);
        (q('channels-add') as HTMLButtonElement).click();
        expect(q('channels-cipher')).toBeNull();
        (modalCreate.mock.lastCall![0] as { nzData: ChannelFormData }).nzData.onCipherMissing!();
        await settle();
        expect(q('channels-cipher')).not.toBeNull();
        expect(q('channels-error')).toBeNull();
      });
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('create and edit (the dialog)', () => {
    function options(): ModalOptions {
      return modalCreate.mock.lastCall![0] as ModalOptions;
    }

    it('Add opens the generated form as a dialog that cannot be closed by a click outside', async () => {
      await boot(OWNER);
      (q('channels-add') as HTMLButtonElement).click();
      expect(modalCreate).toHaveBeenCalledTimes(1);
      expect(options().nzContent).toBe(ChannelFormComponent);
      const data = options().nzData as ChannelFormData;
      expect(data.clusterId).toBe(CLUSTER);
      expect(data.channel).toBeNull();
      expect(data.catalog).toEqual(TEST_CATALOG); // the form is generated from the catalog the page read
      expect(options().nzTitle).toBe('Add notification channel');
      expect(options().nzMaskClosable).toBe(false);
      expect(options().nzFooter).toBeNull();
    });

    it('Edit opens it with the channel as it was listed', async () => {
      await boot(OWNER);
      (inRow('c-slack', 'channel-edit') as HTMLButtonElement).click();
      const data = options().nzData as ChannelFormData;
      expect(data.channel).toEqual(listed([slack])[0]);
      expect(data.catalog).toEqual(TEST_CATALOG);
      expect(options().nzTitle).toBe('Edit notification channel');
    });

    it('a saved new channel joins the list, with a toast and an announcement', async () => {
      await boot(OWNER, [slack]);
      (q('channels-add') as HTMLButtonElement).click();
      const made = apiChannel('teams', { id: 'c-new', displayName: 'New one' });
      afterClose.next(made);
      await settle();
      expect(rowOf('c-new')).not.toBeNull();
      expect(message.success).toHaveBeenCalledWith('Channel created');
      expect(q('channels-status')?.textContent).toContain('Channel created');
      expect(inRow('c-new', 'channel-last')?.textContent).toContain('No deliveries yet');
    });

    it('a saved edit replaces the row (the new version, the new name) and keeps the last delivery the list showed (an update answer carries none)', async () => {
      await boot(OWNER, [slack], { 'c-slack': lastDelivery({ outcome: 'timeout' }) });
      (inRow('c-slack', 'channel-edit') as HTMLButtonElement).click();
      afterClose.next({ ...slack, displayName: 'Renamed', version: 4 }); // no lastDelivery key, as the update route answers
      await settle();
      expect(inRow('c-slack', 'channel-name')?.textContent).toBe('Renamed');
      expect(component.channels().find((c) => c.id === 'c-slack')?.version).toBe(4);
      expect(inRow('c-slack', 'channel-last')?.textContent).toContain('Timed out');
      expect(message.success).toHaveBeenCalledWith('Channel saved');
    });

    it('a dialog closed without saving changes nothing', async () => {
      await boot(OWNER, [slack]);
      (q('channels-add') as HTMLButtonElement).click();
      afterClose.next(null);
      await settle();
      expect(component.channels().length).toBe(1);
      expect(message.success).not.toHaveBeenCalled();
    });

    it('a channel of a kind this page does not know is listed, with no Edit button, but can be tested and deleted', async () => {
      await boot(OWNER, [apiChannel('slack', { id: 'c-x', kind: 'carrier-pigeon', displayName: 'Pigeon' })]);
      expect(rowOf('c-x')?.textContent).toContain('carrier-pigeon');
      expect(inRow('c-x', 'channel-edit')).toBeNull();
      expect(inRow('c-x', 'channel-test')).not.toBeNull();
      expect(inRow('c-x', 'channel-delete')).not.toBeNull();
    });

    it('does nothing when called without the right (the template hides it, the method refuses too)', async () => {
      await boot(MANAGER);
      component.openEdit(ntfy);
      component.confirmDelete(ntfy);
      component.requestTest(ntfy);
      expect(modalCreate).not.toHaveBeenCalled();
      expect(modalConfirm).not.toHaveBeenCalled();
      http.expectNone(() => true);
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('delete', () => {
    function confirmOptions(): ModalOptions {
      return modalConfirm.mock.lastCall![0] as ModalOptions;
    }

    it('asks first, names the channel as escaped text, and sends nothing until it is confirmed', async () => {
      const hostile = apiChannel('slack', { id: 'c-h', displayName: '<img src=x onerror=alert(1)>' });
      await boot(OWNER, [hostile]);
      (inRow('c-h', 'channel-delete') as HTMLButtonElement).click();
      expect(modalConfirm).toHaveBeenCalledTimes(1);
      const o = confirmOptions();
      expect(o.nzOkDanger).toBe(true);
      expect(String(o.nzContent)).not.toContain('<img');
      expect(String(o.nzContent)).toContain('&lt;img');
      http.expectNone(() => true);
    });

    it('DELETEs through its cluster, then removes the row with a toast', async () => {
      await boot(OWNER);
      (inRow('c-ntfy', 'channel-delete') as HTMLButtonElement).click();
      (confirmOptions().nzOnOk as () => void)();
      const req = http.expectOne(`${BASE}/c-ntfy`);
      expect(req.request.method).toBe('DELETE');
      req.flush(null, { status: 204, statusText: 'No Content' });
      await settle();
      expect(rowOf('c-ntfy')).toBeNull();
      expect(rowOf('c-slack')).not.toBeNull();
      expect(message.success).toHaveBeenCalledWith('Channel deleted');
    });

    it('a 404 means it is gone already: the row goes, the page says so', async () => {
      await boot(OWNER);
      (inRow('c-ntfy', 'channel-delete') as HTMLButtonElement).click();
      (confirmOptions().nzOnOk as () => void)();
      http.expectOne(`${BASE}/c-ntfy`).flush({ error: 'x', code: '0x00110012' }, { status: 404, statusText: 'x' });
      await settle();
      expect(rowOf('c-ntfy')).toBeNull();
      expect(String(message.error.mock.lastCall![0])).toContain('no longer exists');
    });

    it('a 403 keeps the row and says why, in the page\'s words', async () => {
      await boot(ADMIN);
      (inRow('c-ntfy', 'channel-delete') as HTMLButtonElement).click();
      (confirmOptions().nzOnOk as () => void)();
      http.expectOne(`${BASE}/c-ntfy`).flush({ error: `x ${CANARY}`, code: '0x00110016' }, { status: 403, statusText: 'x' });
      await settle();
      expect(rowOf('c-ntfy')).not.toBeNull();
      const text = String(message.error.mock.lastCall![0]);
      expect(text).toContain('only the channels they created');
      expect(text).not.toContain(CANARY);
      // S7c QA F-4: a failed ACTION is not the list's failure: no red list banner with a "reload" that stays up
      expect(q('channels-error')).toBeNull();
    });

    it('the name sits in a bidi isolate, so a right-to-left override in it cannot reorder the rest of the question (S7c QA)', async () => {
      const spoof = apiChannel('slack', { id: 'c-rlo', displayName: 'evil\u202e txt.exe' });
      await boot(OWNER, [spoof]);
      (inRow('c-rlo', 'channel-delete') as HTMLButtonElement).click();
      const html = String(confirmOptions().nzContent);
      expect(html).toContain('<bdi>');
      expect(html).toContain('</bdi>');
      expect(html.indexOf('<bdi>')).toBeLessThan(html.indexOf('\u202e'));
      expect(html.indexOf('\u202e')).toBeLessThan(html.indexOf('</bdi>'));
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('test send', () => {
    async function sendTest(id: string): Promise<void> {
      (inRow(id, 'channel-test') as HTMLButtonElement).click();
      await settle();
    }

    it('POSTs with no body and shows the result: verdict, outcome, retryable, latency, status class, remote id, logged', async () => {
      await boot(OWNER);
      await sendTest('c-slack');
      const req = http.expectOne(`${BASE}/c-slack/test`);
      expect(req.request.method).toBe('POST');
      expect(req.request.body).toBeNull();
      req.flush({ delivered: true, outcome: 'delivered', httpStatusClass: 2, latencyMs: 145, remoteId: 'evt-1', logged: true });
      await settle();
      expect(q('test-verdict')?.textContent?.trim()).toBe('Delivered');
      expect(q('test-outcome')?.textContent?.trim()).toBe('Delivered');
      expect(q('test-retryable')?.textContent?.trim()).toBe('No');
      expect(q('test-status')?.textContent?.trim()).toBe('2xx');
      expect(q('test-remote')?.textContent?.trim()).toBe('evt-1');
      expect(q('channels-test-result')?.textContent).toContain('145 ms');
      expect(q('channels-test-result')?.textContent).toContain('Recorded in the delivery log');
      expect(q('channels-test-result')?.textContent).toContain('Slack ops');
      // it was recorded, so the page reads the list again (the last delivery is a field of it)
      http.expectOne(BASE).flush(listed([slack, ntfy, pagerduty], { 'c-slack': lastDelivery() }));
    });

    it('the destination\'s refusal is DATA: shown, not thrown; a retryable outcome says a retry could succeed', async () => {
      await boot(OWNER);
      await sendTest('c-slack');
      http.expectOne(`${BASE}/c-slack/test`).flush({
        delivered: false,
        outcome: 'rate_limited',
        errorText: 'try later',
        httpStatusClass: 4,
        latencyMs: 20,
        logged: false,
      });
      await settle();
      expect(q('test-verdict')?.textContent?.trim()).toBe('Not delivered');
      expect(q('test-outcome')?.textContent?.trim()).toBe('Rate limited by the destination');
      expect(q('test-retryable')?.textContent?.trim()).toBe('Yes');
      expect(q('test-message')?.textContent?.trim()).toBe('try later');
      expect(message.error).not.toHaveBeenCalled();
    });

    it('shows the destination\'s text as plain text and an unknown outcome as "Other"', async () => {
      await boot(OWNER);
      await sendTest('c-slack');
      http.expectOne(`${BASE}/c-slack/test`).flush({
        delivered: false,
        outcome: `brand_new_${CANARY}`,
        errorText: '<img src=x onerror=alert(1)>',
        latencyMs: 1,
        logged: false,
      });
      await settle();
      expect(el().querySelector('img')).toBeNull();
      expect(q('test-message')?.textContent).toContain('<img src=x');
      expect(q('test-outcome')?.textContent?.trim()).toBe('Other');
      expect(q('channels-test-result')?.textContent).not.toContain(CANARY);
    });

    it('a logged test reads the list again, so the last delivery of the channels is fresh (no per-channel read)', async () => {
      await boot(OWNER);
      await sendTest('c-slack');
      http.expectOne(`${BASE}/c-slack/test`).flush({ delivered: true, outcome: 'delivered', latencyMs: 1, logged: true });
      await settle();
      http.expectNone((r) => /\/c-slack\/deliveries/.test(r.url));
      http.expectOne(BASE).flush(listed([slack, ntfy, pagerduty], { 'c-slack': lastDelivery({ outcome: 'timeout', origin: 'test' }) }));
      await settle();
      expect(inRow('c-slack', 'channel-last')?.textContent).toContain('Timed out');
      expect(inRow('c-slack', 'channel-last')?.textContent).toContain('(test)');
    });

    it('a test that was NOT logged reads nothing again', async () => {
      await boot(OWNER);
      await sendTest('c-slack');
      http.expectOne(`${BASE}/c-slack/test`).flush({ delivered: true, outcome: 'delivered', latencyMs: 1, logged: false });
      await settle();
      http.expectNone(BASE);
    });

    it('a failed read after a logged test leaves the page as it was (no banner, no blanked list)', async () => {
      await boot(OWNER, [slack], { 'c-slack': lastDelivery({ outcome: 'delivered' }) });
      await sendTest('c-slack');
      http.expectOne(`${BASE}/c-slack/test`).flush({ delivered: true, outcome: 'delivered', latencyMs: 1, logged: true });
      await settle();
      http.expectOne(BASE).flush({ error: 'x', code: '0x00090001' }, { status: 503, statusText: 'x' });
      await settle();
      expect(q('channels-error')).toBeNull();
      expect(inRow('c-slack', 'channel-last')?.textContent).toContain('Delivered');
    });

    it('while it runs the button is disabled, so one click is one test', async () => {
      await boot(OWNER);
      (inRow('c-slack', 'channel-test') as HTMLButtonElement).click();
      await settle();
      expect((inRow('c-slack', 'channel-test') as HTMLButtonElement).disabled).toBe(true);
      component.requestTest(slack);
      const reqs = http.match(`${BASE}/c-slack/test`);
      expect(reqs.length).toBe(1);
      reqs[0].flush({ delivered: true, outcome: 'delivered', latencyMs: 1, logged: false });
      await settle();
      expect((inRow('c-slack', 'channel-test') as HTMLButtonElement).disabled).toBe(false);
    });

    it('429 0x00110015: says when to try again and disables that button until then', async () => {
      await boot(OWNER);
      const timeouts: { fn: () => void; ms: number }[] = [];
      const spy = vi.spyOn(globalThis, 'setTimeout').mockImplementation(((fn: () => void, ms?: number) => {
        timeouts.push({ fn, ms: ms ?? 0 });
        return 0 as unknown as ReturnType<typeof setTimeout>;
      }) as typeof setTimeout);
      try {
        component.requestTest(slack);
        http.expectOne(`${BASE}/c-slack/test`).flush(
          { error: 'too many test sends, try again later', code: '0x00110015' },
          { status: 429, statusText: 'Too Many Requests', headers: { 'Retry-After': '17' } },
        );
        fixture.detectChanges();
        expect(q('test-error')?.getAttribute('data-kind')).toBe('rateLimited');
        expect(q('test-retry')?.textContent).toContain('17 s');
        // S7c QA F-4: the test says its own result; the LIST's red banner (and its reload button) is not raised
        expect(q('channels-error')).toBeNull();
        expect(q('channels-reload')).toBeNull();
        expect((inRow('c-slack', 'channel-test') as HTMLButtonElement).disabled).toBe(true);
        // the block is in the method too, not only in the button's disabled attribute (S7c QA: plant F03 survived)
        component.requestTest(slack);
        http.expectNone(`${BASE}/c-slack/test`);
        // the other channels are not blocked
        expect((inRow('c-ntfy', 'channel-test') as HTMLButtonElement).disabled).toBe(false);
        const unblock = timeouts.find((t) => t.ms === 17000);
        expect(unblock).toBeDefined();
        unblock!.fn();
        fixture.detectChanges();
        expect((inRow('c-slack', 'channel-test') as HTMLButtonElement).disabled).toBe(false);
      } finally {
        spy.mockRestore();
      }
    });

    it('a Retry-After beyond what a timer can hold blocks for an hour at most (a timer over 2^31 ms fires AT ONCE and would end the block)', async () => {
      await boot(OWNER);
      const timeouts: { fn: () => void; ms: number }[] = [];
      const spy = vi.spyOn(globalThis, 'setTimeout').mockImplementation(((fn: () => void, ms?: number) => {
        timeouts.push({ fn, ms: ms ?? 0 });
        return 0 as unknown as ReturnType<typeof setTimeout>;
      }) as typeof setTimeout);
      try {
        component.requestTest(slack);
        http.expectOne(`${BASE}/c-slack/test`).flush(
          { error: 'x', code: '0x00110015' },
          { status: 429, statusText: 'Too Many Requests', headers: { 'Retry-After': '3000000' } }, // 34 days
        );
        fixture.detectChanges();
        expect((inRow('c-slack', 'channel-test') as HTMLButtonElement).disabled).toBe(true);
        const blocks = timeouts.filter((t) => t.ms >= 1000);
        expect(blocks.length).toBeGreaterThan(0);
        for (const t of blocks) expect(t.ms).toBeLessThanOrEqual(3600 * 1000);
        expect(blocks.some((t) => t.ms === 3600 * 1000)).toBe(true);
      } finally {
        spy.mockRestore();
      }
    });

    it('403 and 404 and 503 are said in the page\'s words, not the server\'s', async () => {
      const cases: [number, string, string, string][] = [
        [403, '0x00110016', 'notCreator', 'only the channels they created'],
        [404, '0x00110012', 'notFound', 'no longer exists'],
        [503, '0x00090001', 'unavailable', 'busy or unavailable'],
      ];
      for (const [status, code, kind, words] of cases) {
        if (status !== 403) TestBed.resetTestingModule();
        await boot(OWNER);
        component.requestTest(slack);
        http.expectOne(`${BASE}/c-slack/test`).flush({ error: `x ${CANARY}`, code }, { status, statusText: 'x' });
        await settle();
        expect(q('test-error')?.getAttribute('data-kind'), String(status)).toBe(kind);
        expect(q('test-error')?.textContent).toContain(words);
        expect(el().innerHTML).not.toContain(CANARY);
      }
    });

    it('503 0x00110017 on a test shows the administrator notice on the page', async () => {
      await boot(OWNER);
      component.requestTest(slack);
      http.expectOne(`${BASE}/c-slack/test`).flush({ error: 'x', code: '0x00110017' }, { status: 503, statusText: 'x' });
      await settle();
      expect(q('channels-cipher')).not.toBeNull();
    });

    it('PagerDuty and Opsgenie ask first: a test raises a real incident; nothing is sent until the user agrees', async () => {
      await boot(OWNER);
      (inRow('c-pd', 'channel-test') as HTMLButtonElement).click();
      expect(modalConfirm).toHaveBeenCalledTimes(1);
      const o = modalConfirm.mock.lastCall![0] as ModalOptions;
      expect(String(o.nzTitle)).toBe('Test PagerDuty?');
      expect(String(o.nzContent)).toContain('real incident');
      http.expectNone(() => true);
      (o.nzOnOk as () => void)();
      http.expectOne(`${BASE}/c-pd/test`).flush({ delivered: true, outcome: 'delivered', latencyMs: 1, logged: false });
      await settle();
    });

    it('any other kind is tested at once, with no question', async () => {
      await boot(OWNER);
      (inRow('c-slack', 'channel-test') as HTMLButtonElement).click();
      expect(modalConfirm).not.toHaveBeenCalled();
      http.expectOne(`${BASE}/c-slack/test`).flush({ delivered: true, outcome: 'delivered', latencyMs: 1, logged: false });
      await settle();
    });

    it('the result can be dismissed, and it goes when its channel is deleted', async () => {
      await boot(OWNER);
      component.requestTest(slack);
      http.expectOne(`${BASE}/c-slack/test`).flush({ delivered: true, outcome: 'delivered', latencyMs: 1, logged: false });
      await settle();
      (q('channels-test-dismiss') as HTMLButtonElement).click();
      await settle();
      expect(q('channels-test-result')).toBeNull();
      component.requestTest(slack);
      http.expectOne(`${BASE}/c-slack/test`).flush({ delivered: true, outcome: 'delivered', latencyMs: 1, logged: false });
      await settle();
      (inRow('c-slack', 'channel-delete') as HTMLButtonElement).click();
      ((modalConfirm.mock.lastCall![0] as ModalOptions).nzOnOk as () => void)();
      http.expectOne(`${BASE}/c-slack`).flush(null, { status: 204, statusText: 'No Content' });
      await settle();
      expect(q('channels-test-result')).toBeNull();
    });

    it('announces the verdict politely for a screen reader', async () => {
      await boot(OWNER);
      component.requestTest(slack);
      http.expectOne(`${BASE}/c-slack/test`).flush({ delivered: false, outcome: 'rejected', latencyMs: 1, logged: false });
      await settle();
      expect(q('channels-status')?.textContent).toContain('Not delivered');
      expect(q('channels-status')?.getAttribute('aria-live')).toBe('polite');
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('the delivery history of the cluster', () => {
    it('shows the newest page of ALL the channels as soon as the list is there (one request, the cluster route)', async () => {
      await create();
      fixture.detectChanges();
      http.expectOne(`/api/clusters/${CLUSTER}/my-role`).flush(OWNER);
      await settle();
      http.expectOne(BASE).flush(listed([slack, ntfy]));
      http.match(`/api/clusters/${CLUSTER}/members`).forEach((r) => r.flush([]));
      catalogRequests().forEach((r) => r.flush(catalogWire()));
      await settle();
      const reqs = historyRequests();
      expect(reqs.length).toBe(1);
      expect(reqs[0].request.params.get('channel')).toBeNull();
      expect(reqs[0].request.params.get('limit')).toBe('50');
      expect(reqs[0].request.params.has('before')).toBe(false);
      expect(reqs[0].request.params.has('after')).toBe(false);
      reqs[0].flush([delivery({ id: 9, channelId: 'c-slack' }), delivery({ id: 8, channelId: 'c-ntfy', outcome: 'timeout' })]);
      await settle();
      const rows = Array.from(el().querySelectorAll('[data-testid="log-row"]'));
      expect(rows.length).toBe(2);
      expect(rows.map((r) => r.querySelector('[data-testid="log-row-channel"]')?.textContent?.trim())).toEqual(['Slack ops', 'ntfy']);
    });

    it('the Log button of a row filters the history to that channel (channel=, newest page first)', async () => {
      await boot(OWNER);
      (inRow('c-ntfy', 'channel-log') as HTMLButtonElement).click();
      await settle();
      const req = historyRequests()[0];
      expect(req.request.params.get('channel')).toBe('c-ntfy');
      expect(req.request.params.get('limit')).toBe('50');
      expect(req.request.params.has('before')).toBe(false);
      expect(req.request.params.has('after')).toBe(false);
      // and never the per-channel route
      http.expectNone((r) => /\/notification-channels\/[^/]+\/deliveries/.test(r.url));
      req.flush([delivery({ id: 3, outcome: 'timeout' })]);
      await settle();
      expect(el().querySelectorAll('[data-testid="log-row"]').length).toBe(1);
      expect((el().querySelector('[data-testid="log-channel"]') as HTMLSelectElement).value).toBe('c-ntfy');
    });

    it('a channel deleted under the filter returns the log to every channel', async () => {
      await boot(OWNER);
      (inRow('c-ntfy', 'channel-log') as HTMLButtonElement).click();
      await settle();
      historyRequests().forEach((r) => r.flush([]));
      await settle();
      component.confirmDelete(ntfy);
      ((modalConfirm.mock.lastCall![0] as ModalOptions).nzOnOk as () => void)();
      http.expectOne(`${BASE}/c-ntfy`).flush(null, { status: 204, statusText: 'No Content' });
      await settle();
      const reqs = historyRequests();
      expect(reqs.length).toBe(1);
      expect(reqs[0].request.params.get('channel')).toBeNull();
      reqs[0].flush([]);
      await settle();
      expect((el().querySelector('[data-testid="log-channel"]') as HTMLSelectElement).value).toBe('');
    });

    it('is not shown while the cluster has no channel', async () => {
      await boot(OWNER, []);
      expect(q('delivery-log')).toBeNull();
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('accessibility and layout hooks', () => {
    it('the list is a table with a caption and scoped headers inside a focusable scroll region', async () => {
      await boot(OWNER);
      expect(el().querySelector('[data-testid="channels-table"] caption')?.textContent).toContain('Notification channels');
      const heads = Array.from(el().querySelectorAll('[data-testid="channels-table"] thead th'));
      expect(heads.length).toBe(7);
      for (const th of heads) expect(th.getAttribute('scope')).toBe('col');
      const region = q('channels-scroll')!;
      expect(region.getAttribute('role')).toBe('region');
      expect(region.getAttribute('tabindex')).toBe('0');
    });

    it('every row button names its channel', async () => {
      await boot(OWNER);
      expect(inRow('c-slack', 'channel-edit')!.getAttribute('aria-label')).toBe('Edit Slack ops');
      expect(inRow('c-slack', 'channel-delete')!.getAttribute('aria-label')).toBe('Delete Slack ops');
      expect(inRow('c-slack', 'channel-test')!.getAttribute('aria-label')).toBe('Send a test to Slack ops');
      expect(inRow('c-slack', 'channel-log')!.getAttribute('aria-label')).toBe('Delivery log of Slack ops');
      // a channel with no name is named by its kind
      expect(inRow('c-ntfy', 'channel-edit')!.getAttribute('aria-label')).toBe('Edit ntfy');
    });

    it('has one h1, a way back to the cluster, and a polite status region', async () => {
      await boot(OWNER);
      expect(el().querySelectorAll('h1').length).toBe(1);
      expect(el().querySelector('h1')?.textContent?.trim()).toBe('Notification channels');
      expect(q('channels-back')?.getAttribute('href')).toBe(`/clusters/${CLUSTER}`);
      // the page says it is not the personal email / Telegram page of the menu
      expect(q('channels-subtitle')?.textContent).toContain('under Notifications in the menu');
      expect(q('channels-status')?.getAttribute('role')).toBe('status');
    });

    it('has no positive tabindex', async () => {
      await boot(OWNER);
      expect(el().querySelector('[tabindex]:not([tabindex="-1"]):not([tabindex="0"])')).toBeNull();
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('another cluster through the same route instance (S7c QA F-3)', () => {
    const OTHER = 'cluster-2';
    const OTHER_BASE = `/api/clusters/${OTHER}/notification-channels`;

    it('an answer for cluster A that arrives after the switch to B is never drawn under B, and every request names the CURRENT cluster', async () => {
      await create();
      fixture.detectChanges();
      http.expectOne(`/api/clusters/${CLUSTER}/my-role`).flush(OWNER);
      await settle();
      const slowList = http.expectOne(BASE); // the list of A is still in flight ...
      const slowCatalog = http.expectOne(CATALOG_URL); // ... and so is its catalog
      http.match(`/api/clusters/${CLUSTER}/members`).forEach((r) => r.flush([]));

      fixture.componentRef.setInput('clusterId', OTHER); // ... when the route hands this instance cluster B
      await settle();
      expect(slowList.cancelled).toBe(true); // the old request is cancelled, not merely ignored
      expect(slowCatalog.cancelled).toBe(true); // a catalog of A is never the form of B
      http.expectOne(`/api/clusters/${OTHER}/my-role`).flush(OWNER);
      await settle();
      http.expectOne(OTHER_BASE).flush(listed([ntfy]));
      http.expectOne(`/api/clusters/${OTHER}/notification-channel-kinds`).flush(catalogWire());
      http.match(`/api/clusters/${OTHER}/members`).forEach((r) => r.flush([]));
      await settle();
      http.expectOne((r) => r.url === `/api/clusters/${OTHER}/notification-deliveries`).flush([]);
      await settle();

      const names = Array.from(el().querySelectorAll('[data-testid="channel-row"]')).map((r) => r.getAttribute('data-channel-id'));
      expect(names).toEqual([ntfy.id]); // nothing of A
      expect(q('channels-back')?.getAttribute('href')).toBe(`/clusters/${OTHER}`);
    });

    it('the state of A (list, test result, log choice, role) is dropped on the switch, and a role of B that is a Viewer asks for nothing', async () => {
      await boot(OWNER);
      component.testOutcome.set({ channelId: slack.id, name: 'x', result: null, error: null });
      component.logChannelId.set(slack.id);
      fixture.componentRef.setInput('clusterId', OTHER);
      await settle();
      expect(component.channels()).toEqual([]);
      expect(component.testOutcome()).toBeNull();
      expect(component.logChannelId()).toBe('');
      expect(component.catalog()).toBeNull(); // the catalog of A is dropped with the rest
      expect(component.catalogState()).toBe('idle');
      http.expectOne(`/api/clusters/${OTHER}/my-role`).flush(VIEWER);
      await settle();
      expect(q('channels-role-refused')).not.toBeNull();
      expect(http.match((r) => r.url.includes(OTHER_BASE)).length).toBe(0); // a Viewer of B: no channel request
      expect(q('channels-add')).toBeNull();
    });

    it('a test send of A that is answered after the switch writes nothing into B\'s page', async () => {
      await boot(OWNER);
      component.runTest(slack);
      const pending = http.expectOne(`${BASE}/${slack.id}/test`);
      fixture.componentRef.setInput('clusterId', OTHER);
      await settle();
      expect(pending.cancelled).toBe(true);
      expect(component.testOutcome()).toBeNull();
      http.expectOne(`/api/clusters/${OTHER}/my-role`).flush(OWNER);
      await settle();
      http.expectOne(OTHER_BASE).flush([]);
      http.expectOne(`/api/clusters/${OTHER}/notification-channel-kinds`).flush(catalogWire());
      http.match(`/api/clusters/${OTHER}/members`).forEach((r) => r.flush([]));
      await settle();
    });

    it('a dialog open for A is closed on the switch, and a channel it saves late is not added to B\'s list', async () => {
      await boot(OWNER);
      const closeAll = vi.fn();
      ((component as unknown as { modal: NzModalService }).modal as unknown as Record<string, unknown>)['closeAll'] = closeAll;
      component.openCreate();
      fixture.componentRef.setInput('clusterId', OTHER);
      await settle();
      expect(closeAll).toHaveBeenCalled();
      afterClose.next(apiChannel('slack', { id: 'late', createdBy: ME }));
      expect(component.channels().some((c) => c.id === 'late')).toBe(false);
      http.expectOne(`/api/clusters/${OTHER}/my-role`).flush(OWNER);
      await settle();
      http.expectOne(OTHER_BASE).flush([]);
      http.expectOne(`/api/clusters/${OTHER}/notification-channel-kinds`).flush(catalogWire());
      http.match(`/api/clusters/${OTHER}/members`).forEach((r) => r.flush([]));
      await settle();
      expect(component.channels().some((c) => c.id === 'late')).toBe(false);
    });
  });

  it('stops the pending reads when the page is destroyed (no late write)', async () => {
    await create();
    fixture.detectChanges();
    http.expectOne(`/api/clusters/${CLUSTER}/my-role`).flush(OWNER);
    await settle();
    http.expectOne(BASE).flush(listed([slack]));
    http.match(`/api/clusters/${CLUSTER}/members`).forEach((r) => r.flush([]));
    await settle();
    const pendingHistory = http.match((r) => r.url === HISTORY_URL); // the first page of the log, still in flight
    const pendingCatalog = http.match((r) => r.url === CATALOG_URL);
    expect(pendingHistory.length).toBe(1);
    expect(pendingCatalog.length).toBe(1);
    fixture.destroy();
    expect(pendingHistory[0].cancelled).toBe(true);
    expect(pendingCatalog[0].cancelled).toBe(true);
  });
});
