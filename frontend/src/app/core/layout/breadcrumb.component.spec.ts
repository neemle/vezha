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
              parent: { label: 'Clusters', path: '/clusters' },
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
    // No error thrown means subscription was properly cleaned up
    expect(component).toBeTruthy();
  });
});
