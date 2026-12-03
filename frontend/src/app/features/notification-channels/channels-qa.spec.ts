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

  describe('a test send of an incident kind when the page has no catalog (QA-5)', () => {
    it.fails('KNOWN DEFECT QA-5: asks first even though the catalog could not be read: the confirm used to rest on a table of the page', async () => {
      await boot([pagerduty], { refuse: 503 });
      expect(component.catalog()).toBeNull();
      component.requestTest(pagerduty);
      // a PagerDuty or Opsgenie channel raises a REAL incident: with no catalog the page cannot know it is not one
      expect(modalConfirm).toHaveBeenCalledTimes(1);
      expect(http.match(`${BASE}/c-pd/test`).length).toBe(0);
    });
  });

  describe('the administrator notice outlives its cause (QA-6)', () => {
    it.fails('KNOWN DEFECT QA-6: a save that goes through after the 503 clears the notice (the key was provisioned in between)', async () => {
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
  });

  describe('a list answer that was asked for BEFORE a local change (QA-7)', () => {
    it.fails('KNOWN DEFECT QA-7: a quiet refresh that answers after a delete does not bring the deleted channel back', async () => {
      await boot([slack, pagerduty]);
      component.runTest(slack);
      http.expectOne(`${BASE}/c-slack/test`).flush({ delivered: true, outcome: 'delivered', latencyMs: 5, logged: true });
      await settle();
      const staleRead = http.expectOne(BASE); // the list the page asked for after the logged test send: still in flight
      // meanwhile the user deletes the other channel
      (component as unknown as { doDelete(c: ClusterChannel): void }).doDelete(pagerduty);
      http.expectOne(`${BASE}/c-pd`).flush(null, { status: 204, statusText: 'No Content' });
      await settle();
      expect(component.channels().map((c) => c.id)).toEqual(['c-slack']);
      staleRead.flush(listed([slack, pagerduty])); // the answer computed before the delete arrives now
      await settle();
      expect(component.channels().map((c) => c.id)).toEqual(['c-slack']);
    });

    it.fails('KNOWN DEFECT QA-7: a quiet refresh that answers after a create does not drop the created channel', async () => {
      await boot([slack]);
      component.runTest(slack);
      http.expectOne(`${BASE}/c-slack/test`).flush({ delivered: true, outcome: 'delivered', latencyMs: 5, logged: true });
      await settle();
      const staleRead = http.expectOne(BASE);
      component.openCreate();
      afterClose.next(pagerduty);
      await settle();
      expect(component.channels().map((c) => c.id)).toEqual(['c-slack', 'c-pd']);
      staleRead.flush(listed([slack]));
      await settle();
      expect(component.channels().map((c) => c.id)).toEqual(['c-slack', 'c-pd']);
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
