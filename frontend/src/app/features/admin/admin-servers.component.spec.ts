import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { HttpErrorResponse, provideHttpClient } from '@angular/common/http';
import { ActivatedRoute, Params, provideRouter } from '@angular/router';
import { BehaviorSubject, Subject, of, throwError } from 'rxjs';
import { By } from '@angular/platform-browser';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { NzTooltipDirective } from 'ng-zorro-antd/tooltip';
import en from '../../../../public/assets/i18n/en.json';
import { AdminServersComponent } from './admin-servers.component';
import { PlatformAdminService } from '../../core/api/platform-admin.service';
import { AdminServerRow } from '../../core/models/platform-admin.model';

// VEZHA-1: the admin servers table is sorted SERVER-side (sort=customer|cluster|name, order=asc|desc)
// from the column headers; clearing the sort omits both params (the backend default is by name).
describe('AdminServersComponent sorting', () => {
  let fixture: ComponentFixture<AdminServersComponent>;
  let component: AdminServersComponent;
  let getAdminServers: ReturnType<typeof vi.fn>;
  let queryParams$: BehaviorSubject<Params>;

  const row = (id: string, overrides: Partial<AdminServerRow> = {}): AdminServerRow => ({
    id,
    name: `srv-${id}`,
    alias: null,
    hostname: null,
    os: null,
    clusterId: `c-${id}`,
    clusterName: `cluster-${id}`,
    ownerId: `o-${id}`,
    ownerEmail: `owner-${id}@test.com`,
    platformPaused: false,
    ipStickMode: true,
    pinnedIp: null,
    ipMismatchIgnored: false,
    ingestMode: 'Accept',
    activeLicenseLevel: null,
    activeLicenseId: null,
    licenseDaysRemaining: null,
    activeSshSession: false,
    activeVncSession: false,
    createdAt: '2024-01-01T00:00:00Z',
    ...overrides,
  });

  const rows = [row('1'), row('2')];

  const el = (): HTMLElement => fixture.nativeElement as HTMLElement;
  const th = (key: string): HTMLElement =>
    el().querySelector(`th[nzColumnKey="${key}"]`) as HTMLElement;

  const click = async (key: string): Promise<void> => {
    th(key).click();
    await fixture.whenStable();
    fixture.detectChanges();
  };

  /** the four arguments of the n-th (default last) getAdminServers call: ownerId, clusterId, sort, order */
  const args = (n = getAdminServers.mock.calls.length - 1): unknown[] => getAdminServers.mock.calls[n];

  const create = async (queryParams: Params = {}): Promise<void> => {
    queryParams$ = new BehaviorSubject<Params>(queryParams);
    await TestBed.configureTestingModule({
      imports: [AdminServersComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: ActivatedRoute, useValue: { queryParams: queryParams$ } },
        {
          provide: PlatformAdminService,
          useValue: { getAdminServers, getServerDiskUsage: vi.fn().mockReturnValue(of([])) },
        },
      ],
    }).compileComponents();
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', en);
    translate.use('en');
    fixture = TestBed.createComponent(AdminServersComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
  };

  beforeEach(() => {
    getAdminServers = vi.fn().mockReturnValue(of(rows));
  });

  it('loads once without sort params at first', async () => {
    await create();

    expect(getAdminServers).toHaveBeenCalledTimes(1);
    expect(args(0)).toEqual([undefined, undefined, undefined, undefined]);
    expect(component.sortKey()).toBeNull();
  });

  it('renders sorters on the customer, cluster and name columns only', async () => {
    await create();

    for (const key of ['customer', 'cluster', 'name']) {
      expect(th(key), key).toBeTruthy();
      expect(th(key).classList.contains('ant-table-column-has-sorters'), key).toBe(true);
    }
    const sorters = el().querySelectorAll('th.ant-table-column-has-sorters');
    expect(sorters.length).toBe(3);
  });

  it('customer: ascend, then descend, then cleared (no params at all)', async () => {
    await create();

    await click('customer');
    expect(args()).toEqual([undefined, undefined, 'customer', 'asc']);
    expect(th('customer').classList.contains('ant-table-column-sort')).toBe(true);

    await click('customer');
    expect(args()).toEqual([undefined, undefined, 'customer', 'desc']);

    await click('customer');
    expect(args()).toEqual([undefined, undefined, undefined, undefined]);
    expect(component.sortKey()).toBeNull();
    expect(th('customer').classList.contains('ant-table-column-sort')).toBe(false);
    expect(getAdminServers).toHaveBeenCalledTimes(4);
  });

  it('cluster: the first click is ascend and sends sort=cluster', async () => {
    await create();

    await click('cluster');

    expect(args()).toEqual([undefined, undefined, 'cluster', 'asc']);
  });

  it('name: the first click is ascend and sends sort=name', async () => {
    await create();

    await click('name');
    expect(args()).toEqual([undefined, undefined, 'name', 'asc']);

    await click('name');
    expect(args()).toEqual([undefined, undefined, 'name', 'desc']);
  });

  it('switching to another column sorts by that column only, in one request', async () => {
    await create();
    await click('customer');
    await click('customer');
    expect(args()).toEqual([undefined, undefined, 'customer', 'desc']);
    const before = getAdminServers.mock.calls.length;

    await click('cluster');

    expect(getAdminServers).toHaveBeenCalledTimes(before + 1);
    expect(args()).toEqual([undefined, undefined, 'cluster', 'asc']);
    expect(th('customer').classList.contains('ant-table-column-sort')).toBe(false);
    expect(th('cluster').classList.contains('ant-table-column-sort')).toBe(true);
  });

  it('a "no sort" from a column that is not the sorted one is ignored (no request)', async () => {
    await create();
    await click('customer');
    const before = getAdminServers.mock.calls.length;

    component.onSortChange('cluster', null);

    expect(getAdminServers).toHaveBeenCalledTimes(before);
    expect(component.sortKey()).toBe('customer');
  });

  it('keeps the owner filter when a sort is chosen', async () => {
    await create({ ownerId: 'o-1' });
    expect(args(0)).toEqual(['o-1', undefined, undefined, undefined]);

    await click('customer');

    expect(args()).toEqual(['o-1', undefined, 'customer', 'asc']);
  });

  it('keeps the cluster filter when a sort is chosen and when it is cleared', async () => {
    await create({ clusterId: 'c-1' });

    await click('cluster');
    expect(args()).toEqual([undefined, 'c-1', 'cluster', 'asc']);
    await click('cluster');
    await click('cluster');

    expect(args()).toEqual([undefined, 'c-1', undefined, undefined]);
  });

  it('keeps the chosen sort when the filter in the URL changes', async () => {
    await create();
    await click('cluster');
    await click('cluster');
    expect(args()).toEqual([undefined, undefined, 'cluster', 'desc']);

    queryParams$.next({ ownerId: 'o-2' });
    await fixture.whenStable();
    fixture.detectChanges();

    expect(args()).toEqual(['o-2', undefined, 'cluster', 'desc']);
  });

  it('a sort click returns to the first page', async () => {
    await create();
    component.pageIndex.set(3);

    await click('customer');

    expect(component.pageIndex()).toBe(0);
  });

  it('shows the answer of the latest request when an earlier one finishes later', async () => {
    const first = new Subject<AdminServerRow[]>();
    const second = new Subject<AdminServerRow[]>();
    getAdminServers = vi.fn().mockReturnValueOnce(first).mockReturnValueOnce(second);
    await create();

    component.onSortChange('customer', 'ascend');
    second.next([row('B')]);
    first.next([row('A')]); // superseded: must not overwrite
    await fixture.whenStable();

    expect(component.servers().map((s) => s.id)).toEqual(['B']);
    expect(component.loading()).toBe(false);
  });

  describe('a failed load', () => {
    const HOSTILE = '<img src=x onerror=alert(1)>"&\'';

    it('shows the server error text as text, never as markup', async () => {
      getAdminServers = vi.fn().mockReturnValue(
        throwError(() => new HttpErrorResponse({ status: 500, statusText: HOSTILE })),
      );
      await create();

      expect(el().querySelector('img')).toBeNull();
      const box = el().querySelector('.error-message') as HTMLElement;
      expect(box.textContent).toContain(`Failed to load servers: ${HOSTILE}`);
      expect(component.loading()).toBe(false);
    });

    it('a failed sorted load shows the error and the next load clears it', async () => {
      getAdminServers = vi
        .fn()
        .mockReturnValueOnce(of(rows))
        .mockReturnValueOnce(throwError(() => new HttpErrorResponse({ status: 400, statusText: 'Bad Request' })))
        .mockReturnValue(of(rows));
      await create();

      await click('customer');
      expect(el().querySelector('.error-message')?.textContent).toContain('Bad Request');

      component.onSortChange('customer', 'descend');
      fixture.detectChanges();

      expect(args()).toEqual([undefined, undefined, 'customer', 'desc']);
      expect(el().querySelector('.error-message')).toBeNull();
    });
  });

  // VEZHA-1 TL review fixes. F2: `ipStickMode = true` means the server MAY change its address (the default, not
  // enforced); false means data from another address is ignored, so the column must not read "IP Stick Mode: Yes".
  // F1: the pinned address and the live "ignored" state are shown. F9: the first-column header names what is shown and
  // sorted. F10: the in-flight list request is cancelled with the component.
  describe('TL review fixes', () => {
    const text = (node: Element | null | undefined): string => (node?.textContent ?? '').replace(/\s+/g, ' ').trim();
    const headers = (): string[] => Array.from(el().querySelectorAll('th')).map((h) => text(h));
    const cellsOf = (cls: string): HTMLElement[] => Array.from(el().querySelectorAll(`td.${cls}`));
    const tooltipOf = (host: Element): string | undefined =>
      fixture.debugElement
        .queryAll(By.directive(NzTooltipDirective))
        .find((d) => d.nativeElement === host)
        ?.injector.get(NzTooltipDirective).directiveTitle as string | undefined;

    describe('F2: the IP column reads the right way round', () => {
      it('is labelled "May change IP", not "IP Stick Mode"', async () => {
        await create();

        expect(headers()).toContain('May change IP');
        expect(headers().join('|')).not.toContain('IP Stick');
      });

      it('explains Yes (default, not enforced) and No (data ignored if the address changes) in the tooltip', async () => {
        await create();

        const tip = tooltipOf(el().querySelector('th.ip-stick-th') as Element) ?? '';
        expect(tip).toContain('Yes (default)');
        expect(tip).toContain('may change its address');
        expect(tip).toContain('No: the server must stay on its pinned address');
        expect(tip).toContain('its data is ignored if the address changes');
      });

      it('the en wording lives under the keys the template uses', () => {
        expect(en.admin.ipStick).toBe('May change IP');
        expect(en.admin.ipStickHelp).toContain('data is ignored if the address changes');
        expect(en.admin.server).toBe('Server');
      });
    });

    describe('F9: the first column header is what is displayed and sorted', () => {
      it('is "Server" (not "Alias"), still sorts by key name, and the cell shows alias, else name', async () => {
        getAdminServers = vi.fn().mockReturnValue(of([row('1', { alias: 'My Alias' }), row('2')]));
        await create();

        expect(text(th('name'))).toBe('Server');
        expect(headers()).not.toContain('Alias');
        const firstCells = Array.from(el().querySelectorAll('tbody tr.ant-table-row')).map((tr) => text(tr.querySelector('td')));
        expect(firstCells).toEqual(['My Alias', 'srv-2']);
        await click('name');
        expect(args()).toEqual([undefined, undefined, 'name', 'asc']);
      });
    });

    describe('F1: the pinned address and the live ignored state', () => {
      it('shows the pinned address, and a muted dash when nothing is pinned', async () => {
        getAdminServers = vi.fn().mockReturnValue(of([row('1', { pinnedIp: '203.0.113.7' }), row('2', { pinnedIp: null })]));
        await create();

        expect(headers()).toContain('Pinned IP');
        const [pinned, none] = cellsOf('pinned-ip-cell');
        expect(text(pinned.querySelector('.pinned-ip'))).toBe('203.0.113.7');
        expect(text(none.querySelector('.pinned-ip'))).toBe('—');
        expect(none.querySelector('.pinned-ip')?.classList.contains('text-muted')).toBe(true);
        expect(pinned.querySelector('.pinned-ip')?.classList.contains('text-muted')).toBe(false);
      });

      it('shows the "Ignored: address mismatch" badge only on the rows the hub ignores right now', async () => {
        getAdminServers = vi.fn().mockReturnValue(of([
          row('1', { ipStickMode: false, pinnedIp: '203.0.113.7', ipMismatchIgnored: true }),
          row('2', { ipStickMode: false, pinnedIp: '203.0.113.8', ipMismatchIgnored: false }),
          row('3', { ipStickMode: true, pinnedIp: '203.0.113.9', ipMismatchIgnored: false }),
        ]));
        await create();

        const cells = cellsOf('pinned-ip-cell');
        expect(cells.length).toBe(3);
        const badges = cells.map((c) => c.querySelector('.ip-mismatch-badge'));
        expect(badges.map((b) => b !== null)).toEqual([true, false, false]);
        expect(text(badges[0])).toBe('Ignored: address mismatch');
        expect(el().querySelectorAll('.ip-mismatch-badge').length).toBe(1);
      });

      it('the badge carries an explanatory tooltip', async () => {
        getAdminServers = vi.fn().mockReturnValue(of([row('1', { pinnedIp: '203.0.113.7', ipMismatchIgnored: true })]));
        await create();

        const tip = tooltipOf(el().querySelector('.ip-mismatch-badge') as Element) ?? '';
        expect(tip).toContain('pinned one');
        expect(tip).toContain('data is being ignored right now');
      });

      it('renders a hostile pinned address as text, never as markup', async () => {
        const HOSTILE = '<img src=x onerror=alert(1)>';
        getAdminServers = vi.fn().mockReturnValue(of([row('1', { pinnedIp: HOSTILE })]));
        await create();

        expect(el().querySelector('img')).toBeNull();
        expect(text(cellsOf('pinned-ip-cell')[0].querySelector('.pinned-ip'))).toBe(HOSTILE);
      });

      it('the badge follows the data: a reload that clears the mismatch removes it', async () => {
        getAdminServers = vi
          .fn()
          .mockReturnValueOnce(of([row('1', { pinnedIp: '203.0.113.7', ipMismatchIgnored: true })]))
          .mockReturnValue(of([row('1', { pinnedIp: '203.0.113.7', ipMismatchIgnored: false })]));
        await create();
        expect(el().querySelectorAll('.ip-mismatch-badge').length).toBe(1);

        await click('customer');

        expect(el().querySelectorAll('.ip-mismatch-badge').length).toBe(0);
      });
    });

    describe('F10: the in-flight list request is cancelled with the component', () => {
      it('unsubscribes the pending getAdminServers on destroy', async () => {
        const pending = new Subject<AdminServerRow[]>();
        getAdminServers = vi.fn().mockReturnValue(pending);
        await create();
        expect(pending.observed).toBe(true);

        fixture.destroy();

        expect(pending.observed).toBe(false);
      });

      it('an answer that arrives after the destroy does not touch the component', async () => {
        const pending = new Subject<AdminServerRow[]>();
        getAdminServers = vi.fn().mockReturnValue(pending);
        await create();

        fixture.destroy();
        pending.next([row('late')]);

        expect(component.servers()).toEqual([]);
        expect(component.loading()).toBe(true);
      });
    });
  });
});
