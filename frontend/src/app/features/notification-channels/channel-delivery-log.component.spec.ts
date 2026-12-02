import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting, TestRequest } from '@angular/common/http/testing';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { ChannelDeliveryLogComponent } from './channel-delivery-log.component';
import { ClusterChannel } from '../../core/models/notification-channel.model';
import { CANARY, apiChannel, delivery } from './testing/channel-fixtures.testing';
import en from '../../../../public/assets/i18n/en.json';

/**
 * VEZHA-208 S7c: the delivery log of one channel: keyset paging by `beforeId`, the filter by
 * channel, the columns, and what a slow or failed answer may and may not do.
 */
describe('ChannelDeliveryLogComponent (VEZHA-208 S7c)', () => {
  const CLUSTER = 'cluster-1';
  let fixture: ComponentFixture<ChannelDeliveryLogComponent>;
  let component: ChannelDeliveryLogComponent;
  let http: HttpTestingController;

  const slack = apiChannel('slack', { displayName: 'Slack ops' });
  const ntfy = apiChannel('ntfy', { displayName: null });
  const URL = (id: string): string => `/api/clusters/${CLUSTER}/notification-channels/${id}/deliveries`;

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

  async function settle(): Promise<void> {
    for (let i = 0; i < 3; i++) {
      fixture.detectChanges();
      await fixture.whenStable();
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
    fixture.detectChanges();
  }

  /** The one pending request for a channel's log; its query parameters as a plain object. */
  function pending(id: string): { req: TestRequest; limit: string | null; beforeId: string | null } {
    const req = http.expectOne((r) => r.url === URL(id));
    return { req, limit: req.request.params.get('limit'), beforeId: req.request.params.get('beforeId') };
  }

  const page = (from: number, count: number) =>
    Array.from({ length: count }, (_, i) => delivery({ id: from - i }));

  afterEach(() => http.verify());

  it('asks for nothing until a channel is chosen, and says so', async () => {
    await open();
    http.expectNone(() => true);
    expect(q('log-none')?.textContent).toContain('Choose a channel');
    expect((q('log-refresh') as HTMLButtonElement).disabled).toBe(true);
  });

  it('lists the channels in the filter by name, or by kind when it has no name', async () => {
    await open();
    const options = Array.from(el().querySelectorAll('[data-testid="log-channel"] option')).map((o) => o.textContent?.trim());
    expect(options).toEqual(['Choose a channel', 'Slack ops', 'ntfy']);
    expect(el().querySelector('label[for$="-channel"]')?.textContent?.trim()).toBe('Channel');
  });

  it('chosen from the page: reads the newest page with the default size', async () => {
    await open([slack, ntfy], slack.id);
    const { req, limit, beforeId } = pending(slack.id);
    expect(limit).toBe('50');
    expect(beforeId).toBeNull();
    req.flush([delivery({ id: 5 })]);
    await settle();
    expect(rows().length).toBe(1);
  });

  it('chosen in the filter: reads that channel, and switching channel reads the other one from the top', async () => {
    await open();
    const select = q('log-channel') as HTMLSelectElement;
    select.value = slack.id;
    select.dispatchEvent(new Event('change'));
    await settle();
    pending(slack.id).req.flush([delivery({ id: 5 })]);
    await settle();
    select.value = ntfy.id;
    select.dispatchEvent(new Event('change'));
    await settle();
    const second = pending(ntfy.id);
    expect(second.beforeId).toBeNull();
    second.req.flush([]);
    await settle();
    expect(rows().length).toBe(0);
    expect(q('log-empty')?.textContent).toContain('No deliveries recorded');
    expect(component.channelId()).toBe(ntfy.id);
  });

  it('shows time, outcome, severity, origin, attempt, latency, status class and detail for a row', async () => {
    await open([slack], slack.id);
    pending(slack.id).req.flush([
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
    expect(cells[1]).toContain('Rate limited by the destination');
    expect(cells[1]).toContain('(retryable)');
    expect(cells[2]).toBe('Warning');
    expect(cells[3]).toBe('Test');
    expect(cells[4]).toBe('3');
    expect(cells[5]).toBe('1234 ms');
    expect(cells[6]).toBe('4xx');
    expect(cells[7]).toContain('Retry after 30 s.');
    expect(cells[7]).toContain('slow down');
  });

  it('is a table with a caption, column headers with scope and a scroll region that can be focused', async () => {
    await open([slack], slack.id);
    pending(slack.id).req.flush([delivery()]);
    await settle();
    expect(el().querySelector('caption')?.textContent).toContain('newest first');
    const heads = Array.from(el().querySelectorAll('thead th'));
    expect(heads.length).toBe(8);
    for (const th of heads) expect(th.getAttribute('scope')).toBe('col');
    const region = q('log-scroll')!;
    expect(region.getAttribute('role')).toBe('region');
    expect(region.getAttribute('tabindex')).toBe('0');
    expect(region.getAttribute('aria-label')).toBe('Delivery log');
  });

  it('shows an unknown outcome as "Other" and never its text; a missing status class as a dash', async () => {
    await open([slack], slack.id);
    pending(slack.id).req.flush([delivery({ outcome: `new_word_${CANARY}`, httpStatusClass: null, severity: 'weird' })]);
    await settle();
    const text = rows()[0].textContent!;
    expect(text).toContain('Other');
    expect(text).not.toContain(CANARY);
    expect(text).toContain('—');
  });

  it('shows the destination\'s own error text as plain text: markup is not markup, control characters are blanked, the length is bounded', async () => {
    await open([slack], slack.id);
    pending(slack.id).req.flush([delivery({ outcome: 'rejected', errorText: `<img src=x onerror=alert(1)>\u0000\n${'z'.repeat(500)}` })]);
    await settle();
    expect(el().querySelector('img')).toBeNull();
    const detail = rows()[0].querySelectorAll('td')[7].textContent!;
    expect(detail).toContain('<img src=x');
    expect(detail.length).toBeLessThanOrEqual(210);
  });

  describe('paging (keyset: the next page is the id of the last row)', () => {
    async function twoPages(): Promise<void> {
      await open([slack], slack.id);
      pending(slack.id).req.flush(page(100, 50));
      await settle();
    }

    it('Older is enabled only when the page is full, and reads beforeId = the last id', async () => {
      await twoPages();
      expect((q('log-older') as HTMLButtonElement).disabled).toBe(false);
      expect((q('log-newer') as HTMLButtonElement).disabled).toBe(true);
      expect(q('log-page')?.textContent).toContain('Page 1');
      (q('log-older') as HTMLButtonElement).click();
      await settle();
      const second = pending(slack.id);
      expect(second.beforeId).toBe('51');
      expect(second.limit).toBe('50');
      second.req.flush(page(50, 10));
      await settle();
      expect(rows().length).toBe(10);
      expect(q('log-page')?.textContent).toContain('Page 2');
      // a short page is the end
      expect((q('log-older') as HTMLButtonElement).disabled).toBe(true);
      expect((q('log-newer') as HTMLButtonElement).disabled).toBe(false);
    });

    it('Newer re-reads the page before with the cursor it was read with', async () => {
      await twoPages();
      (q('log-older') as HTMLButtonElement).click();
      await settle();
      pending(slack.id).req.flush(page(50, 50));
      await settle();
      (q('log-older') as HTMLButtonElement).click();
      await settle();
      const third = pending(slack.id);
      expect(third.beforeId).toBe('1');
      third.req.flush(page(0, 3));
      await settle();
      expect(q('log-page')?.textContent).toContain('Page 3');
      (q('log-newer') as HTMLButtonElement).click();
      await settle();
      const back = pending(slack.id);
      expect(back.beforeId).toBe('51'); // the cursor of page 2
      back.req.flush(page(50, 50));
      await settle();
      expect(q('log-page')?.textContent).toContain('Page 2');
      (q('log-newer') as HTMLButtonElement).click();
      await settle();
      const first = pending(slack.id);
      expect(first.beforeId).toBeNull();
      first.req.flush(page(100, 50));
      await settle();
      expect(q('log-page')?.textContent).toContain('Page 1');
    });

    it('a page-size change goes back to the newest page with the new limit (25, 50, 100 or 200 only)', async () => {
      await twoPages();
      const size = q('log-page-size') as HTMLSelectElement;
      expect(Array.from(size.options).map((o) => o.value)).toEqual(['25', '50', '100', '200']);
      size.value = '200';
      size.dispatchEvent(new Event('change'));
      await settle();
      const req = pending(slack.id);
      expect(req.limit).toBe('200');
      expect(req.beforeId).toBeNull();
      req.req.flush(page(100, 3));
      await settle();
      expect((q('log-older') as HTMLButtonElement).disabled).toBe(true);
    });

    it('a page-size change on a LATER page goes back to page 1: the old cursors are dropped (S7c QA: plant H07 survived)', async () => {
      await twoPages();
      (q('log-older') as HTMLButtonElement).click();
      await settle();
      pending(slack.id).req.flush(page(50, 50));
      await settle();
      expect(q('log-page')?.textContent).toContain('Page 2');
      const size = q('log-page-size') as HTMLSelectElement;
      size.value = '25';
      size.dispatchEvent(new Event('change'));
      await settle();
      const req = pending(slack.id);
      expect(req.beforeId).toBeNull();
      expect(req.limit).toBe('25');
      req.req.flush(page(100, 25));
      await settle();
      expect(q('log-page')?.textContent).toContain('Page 1');
      expect((q('log-newer') as HTMLButtonElement).disabled).toBe(true); // nothing before the newest page
    });

    it('switching channel on a LATER page starts the other channel at page 1: its Newer is off and it reads from the top (S7c QA: plant H06 survived)', async () => {
      await open([slack, ntfy], slack.id); // both channels in the filter
      pending(slack.id).req.flush(page(100, 50));
      await settle();
      (q('log-older') as HTMLButtonElement).click();
      await settle();
      pending(slack.id).req.flush(page(50, 50));
      await settle();
      expect((q('log-newer') as HTMLButtonElement).disabled).toBe(false);
      const select = q('log-channel') as HTMLSelectElement;
      select.value = ntfy.id;
      select.dispatchEvent(new Event('change'));
      await settle();
      const other = pending(ntfy.id);
      expect(other.beforeId).toBeNull();
      other.req.flush(page(9, 5));
      await settle();
      expect(q('log-page')?.textContent).toContain('Page 1');
      expect((q('log-newer') as HTMLButtonElement).disabled).toBe(true);
    });

    it('Refresh re-reads the current page', async () => {
      await twoPages();
      (q('log-older') as HTMLButtonElement).click();
      await settle();
      pending(slack.id).req.flush(page(50, 50));
      await settle();
      (q('log-refresh') as HTMLButtonElement).click();
      await settle();
      expect(pending(slack.id).beforeId).toBe('51');
    });

    it('an empty page after "Older" says there is nothing older, and Newer is still there', async () => {
      await twoPages();
      (q('log-older') as HTMLButtonElement).click();
      await settle();
      pending(slack.id).req.flush([]);
      await settle();
      expect(q('log-empty')?.textContent).toContain('No older deliveries');
      // S7c QA F-5: the title promised "Newer is still there" and the assertion never looked; the pager was drawn only
      // beside rows, so a full final page left the user on an empty page with no way back
      const newer = q('log-newer') as HTMLButtonElement;
      expect(newer).not.toBeNull();
      expect(newer.disabled).toBe(false);
      expect((q('log-older') as HTMLButtonElement).disabled).toBe(true); // nothing older than nothing
      expect(q('log-page')?.textContent).toContain('Page 2');
      newer.click();
      await settle();
      const back = pending(slack.id);
      expect(back.beforeId).toBeNull(); // the first page's own cursor
      back.req.flush(page(100, 50));
      await settle();
      expect(rows().length).toBe(50);
      expect(q('log-page')?.textContent).toContain('Page 1');
    });

    it('an error on an older page keeps the way back (Newer) beside the message', async () => {
      await twoPages();
      (q('log-older') as HTMLButtonElement).click();
      await settle();
      pending(slack.id).req.flush({ error: 'x', code: '0x00090001' }, { status: 503, statusText: 'x', headers: { 'Retry-After': '5' } });
      await settle();
      expect(q('log-error')).not.toBeNull();
      expect((q('log-newer') as HTMLButtonElement).disabled).toBe(false);
    });
  });

  describe('failures and races', () => {
    it('a 403 is said in the page\'s words and shows no rows', async () => {
      await open([slack], slack.id);
      pending(slack.id).req.flush({ error: `x ${CANARY}`, code: '0x00110002' }, { status: 403, statusText: 'Forbidden' });
      await settle();
      expect(q('log-error')?.textContent).toContain('Your role cannot do this');
      expect(el().innerHTML).not.toContain(CANARY);
      expect(rows().length).toBe(0);
    });

    it('a 404 (the channel is gone) and a 503 with Retry-After are said, the second with the time', async () => {
      await open([slack], slack.id);
      pending(slack.id).req.flush({ error: 'x', code: '0x00110012' }, { status: 404, statusText: 'Not Found' });
      await settle();
      expect(q('log-error')?.textContent).toContain('no longer exists');
      (q('log-refresh') as HTMLButtonElement).click();
      await settle();
      pending(slack.id).req.flush({ error: 'x', code: '0x00090001' }, { status: 503, statusText: 'Service Unavailable', headers: { 'Retry-After': '5' } });
      await settle();
      expect(q('log-error')?.textContent).toContain('5 s');
    });

    it('a slow answer for the channel the user left never replaces the list of the one they are on', async () => {
      await open();
      const select = q('log-channel') as HTMLSelectElement;
      select.value = slack.id;
      select.dispatchEvent(new Event('change'));
      await settle();
      const first = http.expectOne((r) => r.url === URL(slack.id));
      select.value = ntfy.id;
      select.dispatchEvent(new Event('change'));
      await settle();
      expect(first.cancelled).toBe(true);
      pending(ntfy.id).req.flush([delivery({ id: 2, outcome: 'timeout' })]);
      await settle();
      expect(rows().length).toBe(1);
      expect(rows()[0].textContent).toContain('Timed out');
    });

    it('a channel deleted under the log empties it and asks for nothing more', async () => {
      await open([slack, ntfy], slack.id);
      pending(slack.id).req.flush([delivery()]);
      await settle();
      fixture.componentRef.setInput('channels', [ntfy]);
      await settle();
      http.expectNone(() => true);
      expect(component.selected()).toBe('');
      expect(q('log-none')).not.toBeNull();
    });

    it('cancels the request in flight when the page is destroyed (no late write)', async () => {
      await open([slack], slack.id);
      const { req } = pending(slack.id);
      fixture.destroy();
      expect(req.cancelled).toBe(true);
    });
  });
});
