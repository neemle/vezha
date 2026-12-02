import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { TranslateModule } from '@ngx-translate/core';
import { SidebarComponent } from './sidebar.component';
import { AuthService } from '../auth/auth.service';

describe('SidebarComponent', () => {
  let component: SidebarComponent;
  let fixture: ComponentFixture<SidebarComponent>;
  let authService: AuthService;
  let lightLink: HTMLLinkElement;
  let darkLink: HTMLLinkElement;

  beforeEach(async () => {
    lightLink = document.createElement('link');
    lightLink.id = 'theme-light';
    lightLink.setAttribute('disabled', 'true');
    document.head.appendChild(lightLink);

    darkLink = document.createElement('link');
    darkLink.id = 'theme-dark';
    darkLink.setAttribute('disabled', 'true');
    document.head.appendChild(darkLink);

    await TestBed.configureTestingModule({
      imports: [SidebarComponent, TranslateModule.forRoot()],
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

  afterEach(() => {
    lightLink.remove();
    darkLink.remove();
    // Shared jsdom (isolate:false): the theme ThemeService wrote onto <html> outlives this file.
    document.documentElement.removeAttribute('data-theme');
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should have 7 navigation items', () => {
    expect(component.navItems().length).toBe(7);
  });

  it('should have 5 admin navigation items', () => {
    expect(component.adminNavItems.length).toBe(5);
  });

  it('should include Dashboard in nav items', () => {
    const dashboard = component.navItems().find((item) => item.labelKey === 'nav.dashboard');
    expect(dashboard).toBeTruthy();
    expect(dashboard?.route).toBe('/dashboard');
    expect(dashboard?.icon).toBe('dashboard');
  });

  it('should include Clusters in nav items', () => {
    const clusters = component.navItems().find((item) => item.labelKey === 'nav.clusters');
    expect(clusters).toBeTruthy();
    expect(clusters?.route).toBe('/clusters');
  });

  it('should include Alert Rules in nav items', () => {
    const rules = component.navItems().find((item) => item.labelKey === 'nav.alertRules');
    expect(rules).toBeTruthy();
    expect(rules?.route).toBe('/alert-rules');
  });

  it('should include Notifications in nav items', () => {
    const notifications = component.navItems().find((item) => item.labelKey === 'nav.notifications');
    expect(notifications).toBeTruthy();
    expect(notifications?.route).toBe('/notifications');
  });

  it('should include Prometheus in nav items', () => {
    const prometheus = component.navItems().find((item) => item.labelKey === 'nav.prometheus');
    expect(prometheus).toBeTruthy();
    expect(prometheus?.route).toBe('/prometheus');
  });

  it('should include Clusters in admin items', () => {
    const clusters = component.adminNavItems.find((item) => item.labelKey === 'admin.clusters');
    expect(clusters).toBeTruthy();
    expect(clusters?.route).toBe('/admin/clusters');
    expect(clusters?.adminOnly).toBe(true);
  });

  it('should include Geo Blocks in admin items', () => {
    const geoBlocks = component.adminNavItems.find((item) => item.labelKey === 'admin.geoBlocks');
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

  it('should show admin nav items when user is platform admin', () => {
    authService.currentUser.set({
      id: 'admin-1',
      email: 'admin@example.com',
      name: 'Admin',
      isPlatformAdmin: true,
    });
    fixture.detectChanges();

    const compiled = fixture.nativeElement as HTMLElement;
    // Platform admin: both regular navItems (7) and admin items (5) render
    const menuItems = compiled.querySelectorAll('li[nz-menu-item]');
    expect(menuItems.length).toBe(12);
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

  it('should render navigation menu', () => {
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const menu = compiled.querySelector('ul[nz-menu]');
    expect(menu).toBeTruthy();
  });

  it('should inject ThemeService', () => {
    expect(component.themeService).toBeTruthy();
  });
});
