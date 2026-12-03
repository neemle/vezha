import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideRouter, Router } from '@angular/router';
import { provideNzIconsTesting } from 'ng-zorro-antd/icon/testing';
import { of } from 'rxjs';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { BreadcrumbComponent } from './breadcrumb.component';
import { BreadcrumbTestDummyComponent } from './breadcrumb-test-dummy.component';
import { ClusterService } from '../api/cluster.service';
import { ServerService } from '../api/server.service';

/**
 * Most trails are now URL-driven rather than route-data-driven, so the
 * tests stub ClusterService / ServerService with synchronous observables
 * returning a recognisable name per id. That keeps the tests
 * deterministic while still verifying the breadcrumb mirrors the URL.
 */

class StubClusterService {
  getById(id: string) {
    return of({ id, name: `Cluster ${id.toUpperCase()}` });
  }
}

class StubServerService {
  getById(_clusterId: string, serverId: string) {
    return of({
      id: serverId,
      alias: `Server ${serverId.toUpperCase()}`,
      name: serverId,
      hostname: serverId,
    });
  }
}

describe('BreadcrumbComponent', () => {
  let component: BreadcrumbComponent;
  let router: Router;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [BreadcrumbComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideNzIconsTesting(),
        { provide: ClusterService, useClass: StubClusterService },
        { provide: ServerService, useClass: StubServerService },
        provideRouter([
          {
            path: 'dashboard',
            component: BreadcrumbTestDummyComponent,
            data: { breadcrumb: 'Dashboard' },
          },
          {
            path: 'clusters',
            component: BreadcrumbTestDummyComponent,
          },
          {
            path: 'clusters/:id',
            component: BreadcrumbTestDummyComponent,
          },
          {
            path: 'clusters/:clusterId/servers',
            component: BreadcrumbTestDummyComponent,
          },
          {
            path: 'clusters/:clusterId/servers/:serverId',
            component: BreadcrumbTestDummyComponent,
          },
          {
            path: 'clusters/:clusterId/servers/:serverId/live-view',
            component: BreadcrumbTestDummyComponent,
          },
          {
            path: 'clusters/:clusterId/incidents',
            component: BreadcrumbTestDummyComponent,
          },
          {
            path: 'clusters/:clusterId/incidents/:id',
            component: BreadcrumbTestDummyComponent,
          },
          {
            path: 'clusters/:id/audit',
            component: BreadcrumbTestDummyComponent,
          },
          {
            path: 'clusters/:clusterId/notification-channels',
            component: BreadcrumbTestDummyComponent,
          },
          {
            path: 'legacy',
            component: BreadcrumbTestDummyComponent,
            data: {
              breadcrumb: 'Legacy Page',
              parent: { label: 'Home', path: '/dashboard' },
            },
          },
          {
            path: 'plain',
            component: BreadcrumbTestDummyComponent,
          },
        ]),
      ],
    }).compileComponents();

    const fixture = TestBed.createComponent(BreadcrumbComponent);
    component = fixture.componentInstance;
    router = TestBed.inject(Router);
    // Force English fallback strings even without a loader.
    TestBed.inject(TranslateService).setDefaultLang('en');
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should start with empty breadcrumbs', () => {
    expect(component.items()).toEqual([]);
  });

  it('should show a single crumb for /clusters', async () => {
    component.ngOnInit();
    await router.navigate(['/clusters']);
    await flush();
    expect(component.items().length).toBe(1);
    expect(component.items()[0]).toEqual({ label: 'Clusters', path: null });
  });

  it('should show cluster name on a bare cluster page', async () => {
    component.ngOnInit();
    await router.navigate(['/clusters', 'abc']);
    await flush();
    expect(component.items().length).toBe(2);
    expect(component.items()[0]).toEqual({
      label: 'Clusters',
      path: '/clusters',
    });
    expect(component.items()[1]).toEqual({
      label: 'Cluster ABC',
      path: null,
    });
  });

  it('should build a full server sub-tool trail with dynamic names', async () => {
    component.ngOnInit();
    await router.navigate(['/clusters', 'c1', 'servers', 's2', 'live-view']);
    await flush();
    const items = component.items();
    expect(items.length).toBe(5);
    expect(items[0]).toEqual({ label: 'Clusters', path: '/clusters' });
    expect(items[1]).toEqual({ label: 'Cluster C1', path: '/clusters/c1' });
    expect(items[2]).toEqual({ label: 'Servers', path: '/clusters/c1/servers' });
    expect(items[3]).toEqual({
      label: 'Server S2',
      path: '/clusters/c1/servers/s2',
    });
    // In-app this is "Live View" from i18n; tests don't wire up a
    // translation loader, so `humanise()` falls back to sentence case.
    expect(items[4]).toEqual({ label: 'Live view', path: null });
  });

  it('should build a trail for incident detail', async () => {
    component.ngOnInit();
    await router.navigate(['/clusters', 'c5', 'incidents', 'inc-3']);
    await flush();
    const items = component.items();
    expect(items.length).toBe(4);
    expect(items[0].label).toBe('Clusters');
    expect(items[1].label).toBe('Cluster C5');
    expect(items[2]).toEqual({
      label: 'Incidents',
      path: '/clusters/c5/incidents',
    });
    expect(items[3]).toEqual({ label: 'Incident inc-3', path: null });
  });

  it('should show the audit crumb under a cluster', async () => {
    component.ngOnInit();
    await router.navigate(['/clusters', 'c9', 'audit']);
    await flush();
    const items = component.items();
    expect(items.length).toBe(3);
    expect(items[2]).toEqual({ label: 'Audit Log', path: null });
  });

  it('should show the notification channels crumb under a cluster (VEZHA-208 S7c)', async () => {
    component.ngOnInit();
    await router.navigate(['/clusters', 'c9', 'notification-channels']);
    await flush();
    const items = component.items();
    expect(items.length).toBe(3);
    expect(items[2]).toEqual({ label: 'Notification Channels', path: null });
  });

  it('should still honour route-data for non-/clusters routes', async () => {
    component.ngOnInit();
    await router.navigate(['/dashboard']);
    await flush();
    expect(component.items().length).toBe(1);
    expect(component.items()[0].label).toBe('Dashboard');
    expect(component.items()[0].path).toBeNull();
  });

  it('should still honour the legacy parent form', async () => {
    component.ngOnInit();
    await router.navigate(['/legacy']);
    await flush();
    expect(component.items().length).toBe(2);
    expect(component.items()[0]).toEqual({
      label: 'Home',
      path: '/dashboard',
    });
    expect(component.items()[1]).toEqual({
      label: 'Legacy Page',
      path: null,
    });
  });

  it('should show empty breadcrumbs for routes without data (non-cluster)', async () => {
    component.ngOnInit();
    await router.navigate(['/plain']);
    await flush();
    expect(component.items()).toEqual([]);
  });

  it('should update on subsequent navigations', async () => {
    component.ngOnInit();
    await router.navigate(['/dashboard']);
    await flush();
    expect(component.items().length).toBe(1);

    await router.navigate(['/clusters', 'abc']);
    await flush();
    expect(component.items().length).toBe(2);
    expect(component.items()[1].label).toBe('Cluster ABC');
  });

  it('should clean up subscription on destroy', () => {
    component.ngOnInit();
    component.ngOnDestroy();
    expect(component).toBeTruthy();
  });
});

/** Let the router + async name resolution + items.set() all settle.
 *  NavigationEnd fires after the navigate promise resolves, and the
 *  component then awaits cluster/server name promises before setting
 *  signals — so we need a macrotask tick plus a few microtask rounds. */
async function flush(): Promise<void> {
  await new Promise<void>((resolve) => setTimeout(resolve, 0));
  for (let i = 0; i < 5; i += 1) {
    await Promise.resolve();
  }
}
