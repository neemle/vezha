import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting, TestRequest } from '@angular/common/http/testing';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { ChannelDeliveryLogComponent } from './channel-delivery-log.component';
import { ChannelDelivery, ClusterChannel } from '../../core/models/notification-channel.model';
import { CANARY, apiChannel, delivery } from './testing/channel-fixtures.testing';
import en from '../../../../public/assets/i18n/en.json';

/**
 * VEZHA-208 S7c-2: the delivery HISTORY of the cluster (S7d-1: `GET .../notification-deliveries`): the first page
 * of every channel, the filter by channel (`channel=`), keyset paging in both directions (`before` = the id of the
 * last row, `after` = the id of the first row), the columns, and what a slow or failed answer may and may not do.
 *
 * Planted failures (each turns a case red): send `beforeId`, send `after` with the id of the LAST row, keep the
 * cursor over a channel or page-size change, enable Older on a short page, blank the page on an empty Older answer,
 * forget the cluster change, let a cancelled request write, show the destination's error text as markup.
 */
describe('ChannelDeliveryLogComponent (VEZHA-208 S7c-2)', () => {
  const CLUSTER = 'cluster-1';
  const URL = `/api/clusters/${CLUSTER}/notification-deliveries`;
  let fixture: ComponentFixture<ChannelDeliveryLogComponent>;
  let component: ChannelDeliveryLogComponent;
  let http: HttpTestingController;

  const slack = apiChannel('slack', { displayName: 'Slack ops' });
  const ntfy = apiChannel('ntfy', { displayName: null });

  /** `answer: false` leaves the first request open (for the tests that look at it). */
  async function open(channels: ClusterChannel[] = [slack, ntfy], channelId = ''): Promise<void> {
    await TestBed.configureTestingModule({
      imports: [ChannelDeliveryLogComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideHttpClientTesting(),
      ],
    }).compileComponents();
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', en);
    translate.use('en');
    http = TestBed.inject(HttpTestingController);
    fixture = TestBed.createComponent(ChannelDeliveryLogComponent);
    component = fixture.componentInstance;
    fixture.componentRef.setInput('clusterId', CLUSTER);
    fixture.componentRef.setInput('channels', channels);
    if (channelId) fixture.componentRef.setInput('channelId', channelId);
    await settle();
  }

  const el = (): HTMLElement => fixture.nativeElement as HTMLElement;
  const q = (id: string): HTMLElement | null => el().querySelector(`[data-testid="${id}"]`);
  const rows = (): HTMLElement[] => Array.from(el().querySelectorAll<HTMLElement>('[data-testid="log-row"]'));
  const ids = (): string[] => rows().map((r) => r.querySelector('td')!.textContent!.trim());
  const button = (id: string): HTMLButtonElement => q(id) as HTMLButtonElement;

  async function settle(): Promise<void> {
    for (let i = 0; i < 3; i++) {
      fixture.detectChanges();
      await fixture.whenStable();
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
    fixture.detectChanges();
  }

  /** The one pending request of the history, with its query as plain values. */
  function pending(): { req: TestRequest; channel: string | null; limit: string | null; before: string | null; after: string | null } {
    const req = http.expectOne((r) => r.url === URL);
    const p = req.request.params;
    return { req, channel: p.get('channel'), limit: p.get('limit'), before: p.get('before'), after: p.get('after') };
  }

  /** Rows with the ids `from`, `from - 1`, ... (newest first), each through `slack` unless given. */
  const page = (from: number, count: number, channelId = slack.id): ChannelDelivery[] =>
    Array.from({ length: count }, (_, i) => delivery({ id: from - i, channelId }));

  /** The newest page of 50 rows, answered: the usual starting point of a paging test. */
  async function openFull(channelId = ''): Promise<void> {
    await open([slack, ntfy], channelId);
    pending().req.flush(page(100, 50));
    await settle();
  }

  afterEach(() => http.verify());

  // ---------------------------------------------------------------------------------------------
  describe('the first page', () => {
    it('is read as soon as the log appears: every channel, the newest page, the default size, one request', async () => {
      await open();
      const { req, channel, limit, before, after } = pending();
      expect(req.request.method).toBe('GET');
      expect(channel).toBeNull(); // no filter: every channel of the cluster
      expect(limit).toBe('50');
      expect(before).toBeNull();
      expect(after).toBeNull();
      expect(req.request.url).toBe(URL); // the cluster route, not a channel's
      expect(q('log-live')?.textContent).toContain('Loading the delivery log');
      req.flush([delivery({ id: 5 })]);
      await settle();
      expect(rows().length).toBe(1);
      expect(q('log-live')?.textContent).toContain('1 deliveries shown');
    });

    it('can start on a channel the page already named', async () => {
      await open([slack, ntfy], slack.id);
      const { req, channel } = pending();
      expect(channel).toBe(slack.id);
      req.flush([delivery({ id: 5 })]);
      await settle();
      expect((q('log-channel') as HTMLSelectElement).value).toBe(slack.id);
    });

    it('does not start on a channel the list does not have (a stale name from the page): every channel', async () => {
      await open([slack, ntfy], 'c-gone');
      expect(pending().channel).toBeNull();
      http.expectNone(() => true);
    });

    it('says the cluster has no delivery yet, in words, when the answer is an empty list', async () => {
      await open();
      pending().req.flush([]);
      await settle();
      expect(q('log-empty')?.textContent).toContain('No deliveries recorded in this cluster yet');
      expect(rows().length).toBe(0);
      expect(q('log-newer')).toBeNull(); // no pager without rows
      expect(q('log-older')).toBeNull();
    });

    it('says the channel has no delivery yet when a filter is on', async () => {
      await open([slack, ntfy], ntfy.id);
      pending().req.flush([]);
      await settle();
      expect(q('log-empty')?.textContent).toContain('No deliveries recorded for this channel yet');
    });

    it('does not say "empty" before the first answer has arrived', async () => {
      await open();
      expect(q('log-empty')).toBeNull();
      pending().req.flush([]);
      await settle();
      expect(q('log-empty')).not.toBeNull();
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('the filter', () => {
    it('lists "All channels" first and the channels by name, or by kind when a channel has no name', async () => {
      await open();
      pending().req.flush([]);
      await settle();
      const options = Array.from(el().querySelectorAll('[data-testid="log-channel"] option')).map((o) => o.textContent?.trim());
      expect(options).toEqual(['All channels', 'Slack ops', 'ntfy']);
      expect(el().querySelector('label[for$="-channel"]')?.textContent?.trim()).toBe('Channel');
    });

    it('chosen in the filter: reads that channel from the top, and "All channels" reads every channel again', async () => {
      await open();
      pending().req.flush([delivery({ id: 5 })]);
      await settle();
      const select = q('log-channel') as HTMLSelectElement;
      select.value = slack.id;
      select.dispatchEvent(new Event('change'));
      await settle();
      const one = pending();
      expect(one.channel).toBe(slack.id);
      expect(one.before).toBeNull();
      expect(one.after).toBeNull();
      one.req.flush([delivery({ id: 4 })]);
      await settle();
      expect(component.channelId()).toBe(slack.id);
      select.value = '';
      select.dispatchEvent(new Event('change'));
      await settle();
      expect(pending().channel).toBeNull();
      expect(component.channelId()).toBe('');
      http.match(() => true).forEach((r) => r.flush([]));
    });

    it('the page naming another channel (the Log button of a row) switches the filter and reads from the top', async () => {
      await open();
      pending().req.flush([delivery({ id: 5 })]);
      await settle();
      component.channelId.set(ntfy.id);
      await settle();
      const req = pending();
      expect(req.channel).toBe(ntfy.id);
      expect(req.before).toBeNull();
      req.req.flush([]);
      await settle();
      expect((q('log-channel') as HTMLSelectElement).value).toBe(ntfy.id);
    });

    it('shows a row of a channel by the channel\'s name, and a row of a deleted channel as such (the log outlives its channel)', async () => {
      await open();
      pending().req.flush([
        delivery({ id: 3, channelId: slack.id }),
        delivery({ id: 2, channelId: ntfy.id }),
        delivery({ id: 1, channelId: 'c-deleted' }),
      ]);
      await settle();
      const names = rows().map((r) => r.querySelector('[data-testid="log-row-channel"]')!.textContent!.trim());
      expect(names).toEqual(['Slack ops', 'ntfy', 'Deleted channel']);
    });

    it('a channel deleted under the filter returns the log to every channel and reads again', async () => {
      await open([slack, ntfy], slack.id);
      pending().req.flush([delivery({ id: 9, channelId: slack.id })]);
      await settle();
      fixture.componentRef.setInput('channels', [ntfy]);
      await settle();
      const req = pending();
      expect(req.channel).toBeNull();
      expect(component.selected()).toBe('');
      expect(component.channelId()).toBe('');
      req.req.flush([]);
      await settle();
    });

    it('a change of the list that keeps the chosen channel reads nothing again', async () => {
      await open([slack, ntfy], slack.id);
      pending().req.flush([delivery()]);
      await settle();
      fixture.componentRef.setInput('channels', [{ ...slack, displayName: 'Renamed' }, ntfy]);
      await settle();
      http.expectNone(() => true);
      expect((q('log-channel') as HTMLSelectElement).value).toBe(slack.id);
    });

    it('another cluster with the SAME channels and no filter still starts over from the top (the cluster alone restarts the log)', async () => {
      await openFull();
      button('log-older').click();
      await settle();
      pending().req.flush(page(50, 50));
      await settle();
      fixture.componentRef.setInput('clusterId', 'cluster-2');
      await settle();
      const req = http.expectOne((r) => r.url === '/api/clusters/cluster-2/notification-deliveries');
      expect(req.request.params.has('before')).toBe(false);
      expect(req.request.params.has('after')).toBe(false);
      req.flush(page(900, 3));
      await settle();
      expect(rows().length).toBe(3);
      expect(button('log-newer').disabled).toBe(true);
    });

    it('another cluster through the same instance starts over at every channel, from the top', async () => {
      await open([slack, ntfy], slack.id);
      pending().req.flush(page(100, 50));
      await settle();
      button('log-older').click();
      await settle();
      const slow = pending();
      fixture.componentRef.setInput('clusterId', 'cluster-2');
      fixture.componentRef.setInput('channels', [ntfy]);
      await settle();
      expect(slow.req.cancelled).toBe(true);
      const req = http.expectOne((r) => r.url === '/api/clusters/cluster-2/notification-deliveries');
      expect(req.request.params.get('channel')).toBeNull();
      expect(req.request.params.has('before')).toBe(false);
      expect(req.request.params.has('after')).toBe(false);
      req.flush([]);
      await settle();
      expect(rows().length).toBe(0);
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('the rows', () => {
    it('shows time, channel, outcome, severity, origin, attempt, latency, status class and detail for a row', async () => {
      await open([slack], slack.id);
      pending().req.flush([
        delivery({
          id: 7,
          outcome: 'rate_limited',
          severity: 'warning',
          origin: 'test',
          attempt: 3,
          latencyMs: 1234,
          httpStatusClass: 4,
          retryable: true,
          retryAfterSeconds: 30,
          errorText: 'slow down',
          createdAt: '2030-03-04T05:06:07Z',
        }),
      ]);
      await settle();
      const cells = Array.from(rows()[0].querySelectorAll('td')).map((c) => c.textContent!.replace(/\s+/g, ' ').trim());
      expect(cells[0]).toMatch(/^2030-03-0\d \d\d:\d\d:07$/);
      expect(cells[1]).toBe('Slack ops');
      expect(cells[2]).toContain('Rate limited by the destination');
      expect(cells[2]).toContain('(retryable)');
      expect(cells[3]).toBe('Warning');
      expect(cells[4]).toBe('Test');
      expect(cells[5]).toBe('3');
      expect(cells[6]).toBe('1234 ms');
      expect(cells[7]).toBe('4xx');
      expect(cells[8]).toContain('Retry after 30 s.');
      expect(cells[8]).toContain('slow down');
    });

    it('is a table with a caption, column headers with scope and a scroll region that can be focused', async () => {
      await open([slack], slack.id);
      pending().req.flush([delivery()]);
      await settle();
      expect(el().querySelector('caption')?.textContent).toContain('newest first');
      const heads = Array.from(el().querySelectorAll('thead th'));
      expect(heads.length).toBe(9);
      for (const th of heads) expect(th.getAttribute('scope')).toBe('col');
      const region = q('log-scroll')!;
      expect(region.getAttribute('role')).toBe('region');
      expect(region.getAttribute('tabindex')).toBe('0');
      expect(region.getAttribute('aria-label')).toBe('Delivery log');
    });

    it('names its controls (a label per select, a named group, a named pager) and announces what it shows politely', async () => {
      await open();
      pending().req.flush(page(10, 3));
      await settle();
      expect(el().querySelector('[role="group"]')?.getAttribute('aria-label')).toBe('Delivery log controls');
      expect(el().querySelector('label[for$="-size"]')?.textContent?.trim()).toBe('Rows per page');
      expect(el().querySelector('nav')?.getAttribute('aria-label')).toBe('Delivery log pages');
      const live = q('log-live')!;
      expect(live.getAttribute('role')).toBe('status');
      expect(live.getAttribute('aria-live')).toBe('polite');
      expect(live.textContent).toContain('3 deliveries shown, newest first');
      expect(el().querySelector('h2')?.getAttribute('id')).toBe(el().querySelector('section')?.getAttribute('aria-labelledby'));
    });

    it('shows an unknown outcome as "Other" and never its text; a missing status class as a dash', async () => {
      await open([slack], slack.id);
      pending().req.flush([delivery({ outcome: `new_word_${CANARY}`, httpStatusClass: null, severity: 'weird' })]);
      await settle();
      const text = rows()[0].textContent!;
      expect(text).toContain('Other');
      expect(text).not.toContain(CANARY);
      expect(text).toContain('—');
    });

    it('shows the destination\'s own error text as plain text: markup is not markup, control characters are blanked, the length is bounded', async () => {
      await open([slack], slack.id);
      pending().req.flush([delivery({ outcome: 'rejected', errorText: `<img src=x onerror=alert(1)>\u0000\n${'z'.repeat(500)}` })]);
      await settle();
      expect(el().querySelector('img')).toBeNull();
      const detail = rows()[0].querySelectorAll('td')[8].textContent!;
      expect(detail).toContain('<img src=x');
      expect(detail.length).toBeLessThanOrEqual(210);
    });

    it('puts the channel name in a bidi isolate (a right-to-left override in a name cannot reorder the row)', async () => {
      const spoof = apiChannel('slack', { id: 'c-spoof', displayName: 'ops\u202Egnp.exe' });
      await open([spoof]);
      pending().req.flush([delivery({ channelId: 'c-spoof' })]);
      await settle();
      expect(rows()[0].querySelector('[data-testid="log-row-channel"] bdi')).not.toBeNull();
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('paging (keyset by id, both directions)', () => {
    it('Older is enabled when the page is full and reads before = the id of the LAST row, same size and filter', async () => {
      await openFull(slack.id);
      expect(button('log-older').disabled).toBe(false);
      expect(button('log-newer').disabled).toBe(true); // this is the newest page
      button('log-older').click();
      await settle();
      const second = pending();
      expect(second.before).toBe('51'); // the last row of page 1 (100..51)
      expect(second.after).toBeNull();
      expect(second.limit).toBe('50');
      expect(second.channel).toBe(slack.id);
      second.req.flush(page(50, 10));
      await settle();
      expect(rows().length).toBe(10);
      // a short page is the end in that direction; there is a newer page (we came from it)
      expect(button('log-older').disabled).toBe(true);
      expect(button('log-newer').disabled).toBe(false);
    });

    it('Newer reads after = the id of the FIRST row of the page on screen', async () => {
      await openFull();
      button('log-older').click();
      await settle();
      pending().req.flush(page(50, 50)); // 50..1
      await settle();
      button('log-newer').click();
      await settle();
      const back = pending();
      expect(back.after).toBe('50'); // the first row of the page on screen
      expect(back.before).toBeNull();
      expect(back.channel).toBeNull();
      back.req.flush(page(100, 50)); // the nearest 50 above 50: 100..51 (newest first)
      await settle();
      expect(ids().length).toBe(50);
      // a full page: it may or may not be the newest, so Newer stays on until the server says so
      expect(button('log-newer').disabled).toBe(false);
      expect(button('log-older').disabled).toBe(false);
    });

    it('a Newer answer that holds no row says none was found and points at Refresh (not "this is the newest": S7d-1 F-3), and the page stays as it was', async () => {
      await openFull();
      button('log-older').click();
      await settle();
      pending().req.flush(page(50, 50));
      await settle();
      button('log-newer').click();
      await settle();
      pending().req.flush(page(100, 50)); // a full page: Newer is still on
      await settle();
      button('log-newer').click();
      await settle();
      const probe = pending();
      expect(probe.after).toBe('100');
      probe.req.flush([]); // nothing newer than 100
      await settle();
      expect(rows().length).toBe(50); // not blanked
      expect(button('log-newer').disabled).toBe(true);
      expect(q('log-live')?.textContent).toContain('No newer deliveries were found');
      expect(q('log-live')?.textContent).toContain('Refresh');
      expect(q('log-live')?.textContent).not.toContain('this is the newest');
    });

    it('a Newer answer shorter than a page is the newest page: Newer goes off at once', async () => {
      await openFull();
      button('log-older').click();
      await settle();
      pending().req.flush(page(50, 50));
      await settle();
      button('log-newer').click();
      await settle();
      pending().req.flush(page(60, 10)); // only ten rows above 50
      await settle();
      expect(rows().length).toBe(10);
      expect(button('log-newer').disabled).toBe(true);
      expect(button('log-older').disabled).toBe(false); // the page we left is older
    });

    it('an empty page after "Older" says there is nothing older, KEEPS the page, and turns Older off (never an empty page with no way back)', async () => {
      await openFull();
      button('log-older').click();
      await settle();
      pending().req.flush([]);
      await settle();
      expect(rows().length).toBe(50); // S7c QA F-5: the user is never left on an empty page
      expect(q('log-live')?.textContent).toContain('No older deliveries');
      expect(button('log-older').disabled).toBe(true);
      expect(q('log-empty')).toBeNull();
    });

    it('the newest page, short or empty of older rows, has Older off from the start', async () => {
      await open();
      pending().req.flush(page(10, 3));
      await settle();
      expect(button('log-older').disabled).toBe(true);
      expect(button('log-newer').disabled).toBe(true);
    });

    it('a page-size change goes back to the newest page with the new limit (25, 50, 100 or 200 only)', async () => {
      await openFull();
      const size = q('log-page-size') as HTMLSelectElement;
      expect(Array.from(size.options).map((o) => o.value)).toEqual(['25', '50', '100', '200']);
      size.value = '200';
      size.dispatchEvent(new Event('change'));
      await settle();
      const req = pending();
      expect(req.limit).toBe('200');
      expect(req.before).toBeNull();
      expect(req.after).toBeNull();
      req.req.flush(page(100, 3));
      await settle();
      expect(button('log-older').disabled).toBe(true);
    });

    it('a page-size change on a LATER page goes back to the top: no old cursor is sent (S7c QA: plant H07)', async () => {
      await openFull();
      button('log-older').click();
      await settle();
      pending().req.flush(page(50, 50));
      await settle();
      const size = q('log-page-size') as HTMLSelectElement;
      size.value = '25';
      size.dispatchEvent(new Event('change'));
      await settle();
      const req = pending();
      expect(req.before).toBeNull();
      expect(req.after).toBeNull();
      expect(req.limit).toBe('25');
      req.req.flush(page(100, 25));
      await settle();
      expect(button('log-newer').disabled).toBe(true); // the newest page again
    });

    it('switching channel on a LATER page starts the other filter at the top: no cursor, Newer off (S7c QA: plant H06)', async () => {
      await openFull(slack.id);
      button('log-older').click();
      await settle();
      pending().req.flush(page(50, 50));
      await settle();
      expect(button('log-newer').disabled).toBe(false);
      const select = q('log-channel') as HTMLSelectElement;
      select.value = ntfy.id;
      select.dispatchEvent(new Event('change'));
      await settle();
      const other = pending();
      expect(other.channel).toBe(ntfy.id);
      expect(other.before).toBeNull();
      expect(other.after).toBeNull();
      other.req.flush(page(9, 5, ntfy.id));
      await settle();
      expect(button('log-newer').disabled).toBe(true);
    });

    it('Refresh reads the NEWEST page again (the history moves; a page of ids that went stale is not repeated)', async () => {
      await openFull();
      button('log-older').click();
      await settle();
      pending().req.flush(page(50, 50));
      await settle();
      button('log-refresh').click();
      await settle();
      const req = pending();
      expect(req.before).toBeNull();
      expect(req.after).toBeNull();
      req.req.flush(page(120, 50));
      await settle();
      expect(button('log-newer').disabled).toBe(true);
    });

    it('does nothing from a button that is off (the methods refuse too)', async () => {
      await open();
      pending().req.flush(page(10, 3));
      await settle();
      component.older(); // a short page: nothing older
      component.newer(); // the newest page: nothing newer
      http.expectNone(() => true);
    });

    it('asks for one page at a time: a second press while a page is loading sends nothing', async () => {
      await openFull();
      component.older();
      component.older();
      await settle();
      expect(http.match(() => true).length).toBe(1);
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('failures and races', () => {
    it('a 403 is said in the page\'s words, shows no rows and no secret', async () => {
      await open([slack], slack.id);
      pending().req.flush({ error: `x ${CANARY}`, code: '0x00110002' }, { status: 403, statusText: 'Forbidden' });
      await settle();
      expect(q('log-error')?.textContent).toContain('Your role cannot do this');
      expect(q('log-error')?.getAttribute('role')).toBe('alert');
      expect(el().innerHTML).not.toContain(CANARY);
      expect(rows().length).toBe(0);
      expect(q('log-empty')).toBeNull(); // an error is not "no deliveries"
    });

    it('a 404 (the channel is gone) and a 503 with Retry-After are said, the second with the time; Refresh asks again', async () => {
      await open([slack], slack.id);
      pending().req.flush({ error: 'x', code: '0x00110012' }, { status: 404, statusText: 'Not Found' });
      await settle();
      expect(q('log-error')?.textContent).toContain('no longer exists');
      button('log-refresh').click();
      await settle();
      pending().req.flush({ error: 'x', code: '0x00090001' }, { status: 503, statusText: 'Service Unavailable', headers: { 'Retry-After': '5' } });
      await settle();
      expect(q('log-error')?.textContent).toContain('5 s');
    });

    it('a 400 (a parameter the server refused) is the page\'s "malformed request", not the server\'s text', async () => {
      await open();
      pending().req.flush({ error: `before is not a number ${CANARY}`, code: '0x00110003' }, { status: 400, statusText: 'Bad Request' });
      await settle();
      expect(q('log-error')?.getAttribute('data-kind')).toBe('badRequest');
      expect(el().innerHTML).not.toContain(CANARY);
    });

    it('a network error says the server cannot be reached', async () => {
      await open();
      pending().req.error(new ProgressEvent('error'));
      await settle();
      expect(q('log-error')?.getAttribute('data-kind')).toBe('network');
    });

    it('an error on an older page keeps the rows that were being read, and the way back (Newer)', async () => {
      await openFull();
      button('log-older').click();
      await settle();
      pending().req.flush({ error: 'x', code: '0x00090001' }, { status: 503, statusText: 'x', headers: { 'Retry-After': '5' } });
      await settle();
      expect(q('log-error')).not.toBeNull();
      expect(rows().length).toBe(50); // the page the user is reading is not blanked by a failed Older
      expect(button('log-older').disabled).toBe(false); // and Older can be tried again
      button('log-older').click();
      await settle();
      const retry = pending();
      expect(retry.before).toBe('51');
      retry.req.flush(page(50, 50));
      await settle();
      expect(q('log-error')).toBeNull(); // a good answer clears the message
    });

    it('a slow answer for the channel the user left never replaces the list of the one they are on', async () => {
      await open();
      pending().req.flush([]);
      await settle();
      const select = q('log-channel') as HTMLSelectElement;
      select.value = slack.id;
      select.dispatchEvent(new Event('change'));
      await settle();
      const first = pending();
      select.value = ntfy.id;
      select.dispatchEvent(new Event('change'));
      await settle();
      expect(first.req.cancelled).toBe(true);
      const second = pending();
      expect(second.channel).toBe(ntfy.id);
      second.req.flush([delivery({ id: 2, outcome: 'timeout', channelId: ntfy.id })]);
      await settle();
      expect(rows().length).toBe(1);
      expect(rows()[0].textContent).toContain('Timed out');
    });

    it('cancels the request in flight when the page is destroyed (no late write)', async () => {
      await open([slack], slack.id);
      const { req } = pending();
      fixture.destroy();
      expect(req.cancelled).toBe(true);
    });
  });
});
