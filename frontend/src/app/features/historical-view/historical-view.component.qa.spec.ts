import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ComponentRef, provideZonelessChangeDetection } from '@angular/core';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { NEVER, of } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { HistoricalViewComponent } from './historical-view.component';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';

/**
 * VEZHA-23 frontend fix batch, independent QA, finding F-H1: the Historical view with the REAL
 * AuthService.
 *
 * `historical-view.component.spec.ts` and `...range.spec.ts` replace AuthService with
 * `{ getAccessToken: () => 'token' }`. That value can never occur in production any more (the key
 * is purged at startup and nothing writes it), so the specs cannot see that the view refuses to
 * connect on a cookie session. This spec uses the real service and a cookie session (a cached
 * profile, no localStorage token): the view answers "Not authenticated" and opens no EventSource,
 * although the backend would accept the auth cookie (the stream route reads the cookie, not `?token=`).
 *
 * PINNED DEFECT: the expectations below describe the CURRENT behaviour. The fix (TESTING.md) removes
 * the token read, connects with `{ withCredentials: true }` and no `token` parameter; this spec then
 * goes red and is flipped to the second `it`, which is the wanted behaviour and is skipped until then.
 */
class FakeEventSource {
  static instances: FakeEventSource[] = [];
  onmessage: ((event: MessageEvent) => void) | null = null;
  onerror: (() => void) | null = null;
  constructor(
    readonly url: string,
    readonly init?: { withCredentials?: boolean },
  ) {
    FakeEventSource.instances.push(this);
  }
  close(): void {}
}

const SERVER = { id: 's1', name: 'srv', hostname: 'srv.example', clusterId: 'c1' };

describe('HistoricalViewComponent with the real AuthService on a cookie session (F-H1)', () => {
  let fixture: ComponentFixture<HistoricalViewComponent>;
  let component: HistoricalViewComponent;

  beforeEach(async () => {
    FakeEventSource.instances = [];
    vi.stubGlobal('EventSource', FakeEventSource);
    localStorage.clear();

    await TestBed.configureTestingModule({
      imports: [HistoricalViewComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: ServerService, useValue: { getById: () => of(SERVER), getMetricsRange: () => NEVER } },
        { provide: ClusterService, useValue: { getById: () => NEVER } },
        // AuthService: the real class (providedIn root)
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(HistoricalViewComponent);
    component = fixture.componentInstance;
    const ref: ComponentRef<HistoricalViewComponent> = fixture.componentRef;
    ref.setInput('clusterId', 'c1');
    ref.setInput('serverId', 's1');
    fixture.detectChanges();
    await fixture.whenStable();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    localStorage.clear();
  });

  it('PINNED DEFECT: loadData refuses with "Not authenticated" and opens no stream (the cookie is never tried)', () => {
    component.loadData();
    expect(component.errorMessage()).toBe('Not authenticated');
    expect(component.fetching()).toBe(false);
    expect(FakeEventSource.instances.length).toBe(0);
  });

  it.skip('WANTED (after the fix): loadData opens the stream with credentials and no token in the URL', () => {
    component.loadData();
    expect(FakeEventSource.instances.length).toBe(1);
    const es = FakeEventSource.instances[0];
    expect(es.init?.withCredentials).toBe(true);
    expect(es.url).not.toContain('token');
    expect(es.url).toContain('/api/clusters/c1/servers/s1/historical-metrics-stream?');
    expect(component.errorMessage()).toBe('');
  });
});
