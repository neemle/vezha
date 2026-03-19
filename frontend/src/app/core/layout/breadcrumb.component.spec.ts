import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideRouter, Router } from '@angular/router';
import { provideNzIconsTesting } from 'ng-zorro-antd/icon/testing';
import { BreadcrumbComponent } from './breadcrumb.component';
import { BreadcrumbTestDummyComponent } from './breadcrumb-test-dummy.component';

describe('BreadcrumbComponent', () => {
  let component: BreadcrumbComponent;
  let router: Router;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [BreadcrumbComponent],
      providers: [
        provideZonelessChangeDetection(),
        provideNzIconsTesting(),
        provideRouter([
          {
            path: 'dashboard',
            component: BreadcrumbTestDummyComponent,
            data: { breadcrumb: 'Dashboard' },
          },
          {
            path: 'clusters/:id',
            component: BreadcrumbTestDummyComponent,
            data: {
              breadcrumb: 'Cluster Details',
              parents: [
                { label: 'Clusters', path: '/clusters' },
              ],
            },
          },
          {
            path: 'clusters/:clusterId/servers/:serverId/live-view',
            component: BreadcrumbTestDummyComponent,
            data: {
              breadcrumb: 'Live View',
              parents: [
                { label: 'Clusters', path: '/clusters' },
                { label: 'Servers', path: '/clusters/:clusterId/servers' },
              ],
            },
          },
          {
            path: 'clusters/:clusterId/incidents/:id',
            component: BreadcrumbTestDummyComponent,
            data: {
              breadcrumb: 'Incident Details',
              parents: [
                { label: 'Clusters', path: '/clusters' },
                {
                  label: 'Incidents',
                  path: '/clusters/:clusterId/incidents',
                },
              ],
            },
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
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should start with empty breadcrumbs', () => {
    expect(component.items()).toEqual([]);
  });

  it('should show page breadcrumb after navigation', async () => {
    component.ngOnInit();
    await router.navigate(['/dashboard']);
    expect(component.items().length).toBe(1);
    expect(component.items()[0].label).toBe('Dashboard');
    expect(component.items()[0].path).toBeNull();
  });

  it('should show parent and child breadcrumbs', async () => {
    component.ngOnInit();
    await router.navigate(['/clusters', '123']);
    expect(component.items().length).toBe(2);
    expect(component.items()[0].label).toBe('Clusters');
    expect(component.items()[0].path).toBe('/clusters');
    expect(component.items()[1].label).toBe('Cluster Details');
    expect(component.items()[1].path).toBeNull();
  });

  it('should resolve dynamic params in nested parents', async () => {
    component.ngOnInit();
    await router.navigate(['/clusters', 'c-1', 'servers', 's-2', 'live-view']);
    expect(component.items().length).toBe(3);
    expect(component.items()[0]).toEqual({
      label: 'Clusters',
      path: '/clusters',
    });
    expect(component.items()[1]).toEqual({
      label: 'Servers',
      path: '/clusters/c-1/servers',
    });
    expect(component.items()[2]).toEqual({
      label: 'Live View',
      path: null,
    });
  });

  it('should resolve params for incident detail', async () => {
    component.ngOnInit();
    await router.navigate(['/clusters', 'c-5', 'incidents', 'inc-3']);
    expect(component.items().length).toBe(3);
    expect(component.items()[0]).toEqual({
      label: 'Clusters',
      path: '/clusters',
    });
    expect(component.items()[1]).toEqual({
      label: 'Incidents',
      path: '/clusters/c-5/incidents',
    });
    expect(component.items()[2]).toEqual({
      label: 'Incident Details',
      path: null,
    });
  });

  it('should support legacy single parent format', async () => {
    component.ngOnInit();
    await router.navigate(['/legacy']);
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

  it('should show empty breadcrumbs for routes without data', async () => {
    component.ngOnInit();
    await router.navigate(['/plain']);
    expect(component.items()).toEqual([]);
  });

  it('should update breadcrumbs on subsequent navigations', async () => {
    component.ngOnInit();
    await router.navigate(['/dashboard']);
    expect(component.items().length).toBe(1);

    await router.navigate(['/clusters', '456']);
    expect(component.items().length).toBe(2);
  });

  it('should clean up subscription on destroy', () => {
    component.ngOnInit();
    component.ngOnDestroy();
    expect(component).toBeTruthy();
  });
});
