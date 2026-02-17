import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { SidebarComponent } from './sidebar.component';
import { AuthService } from '../auth/auth.service';

describe('SidebarComponent', () => {
  let component: SidebarComponent;
  let fixture: ComponentFixture<SidebarComponent>;
  let authService: AuthService;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [SidebarComponent],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(SidebarComponent);
    component = fixture.componentInstance;
    authService = TestBed.inject(AuthService);
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should have 5 navigation items', () => {
    expect(component.navItems.length).toBe(5);
  });

  it('should have 2 admin navigation items', () => {
    expect(component.adminNavItems.length).toBe(2);
  });

  it('should include Dashboard in nav items', () => {
    const dashboard = component.navItems.find((item) => item.label === 'Dashboard');
    expect(dashboard).toBeTruthy();
    expect(dashboard?.route).toBe('/dashboard');
    expect(dashboard?.icon).toBe('dashboard');
  });

  it('should include Clusters in nav items', () => {
    const clusters = component.navItems.find((item) => item.label === 'Clusters');
    expect(clusters).toBeTruthy();
    expect(clusters?.route).toBe('/clusters');
  });

  it('should include Alert Rules in nav items', () => {
    const rules = component.navItems.find((item) => item.label === 'Alert Rules');
    expect(rules).toBeTruthy();
    expect(rules?.route).toBe('/alert-rules');
  });

  it('should include Notifications in nav items', () => {
    const notifications = component.navItems.find((item) => item.label === 'Notifications');
    expect(notifications).toBeTruthy();
    expect(notifications?.route).toBe('/notifications');
  });

  it('should include Prometheus in nav items', () => {
    const prometheus = component.navItems.find((item) => item.label === 'Prometheus');
    expect(prometheus).toBeTruthy();
    expect(prometheus?.route).toBe('/prometheus');
  });

  it('should include License Management in admin items', () => {
    const license = component.adminNavItems.find((item) => item.label === 'License Management');
    expect(license).toBeTruthy();
    expect(license?.route).toBe('/admin');
    expect(license?.adminOnly).toBe(true);
  });

  it('should include Geo Blocks in admin items', () => {
    const geoBlocks = component.adminNavItems.find((item) => item.label === 'Geo Blocks');
    expect(geoBlocks).toBeTruthy();
    expect(geoBlocks?.route).toBe('/admin/geo-blocks');
    expect(geoBlocks?.adminOnly).toBe(true);
  });

  it('should emit navItemClicked', () => {
    let emitted = false;
    component.navItemClicked.subscribe(() => {
      emitted = true;
    });

    component.navItemClicked.emit();
    expect(emitted).toBe(true);
  });

  it('should show admin section when user is platform admin', () => {
    authService.currentUser.set({
      id: 'admin-1',
      email: 'admin@example.com',
      name: 'Admin',
      isPlatformAdmin: true,
    });
    fixture.detectChanges();

    const compiled = fixture.nativeElement as HTMLElement;
    const sectionLabel = compiled.querySelector('.section-label');
    expect(sectionLabel?.textContent?.trim()).toBe('Admin');
  });

  it('should not show admin section when user is not platform admin', () => {
    authService.currentUser.set({
      id: 'user-1',
      email: 'user@example.com',
      name: 'User',
      isPlatformAdmin: false,
    });
    fixture.detectChanges();

    const compiled = fixture.nativeElement as HTMLElement;
    const sectionLabel = compiled.querySelector('.section-label');
    expect(sectionLabel).toBeNull();
  });

  it('should render navigation list', () => {
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const navList = compiled.querySelector('mat-nav-list');
    expect(navList).toBeTruthy();
  });
});
