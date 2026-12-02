import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { TranslateModule } from '@ngx-translate/core';
import { LayoutComponent } from './layout.component';

describe('LayoutComponent', () => {
  let component: LayoutComponent;
  let fixture: ComponentFixture<LayoutComponent>;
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
      imports: [LayoutComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(LayoutComponent);
    component = fixture.componentInstance;
  });

  afterEach(() => {
    lightLink.remove();
    darkLink.remove();
    // Shared jsdom (isolate:false): the innerWidth spies and the theme ThemeService wrote onto <html> outlive this file.
    vi.restoreAllMocks();
    document.documentElement.removeAttribute('data-theme');
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should start with collapsed false', () => {
    expect(component.collapsed()).toBe(false);
  });

  it('should toggle collapsed on onToggleSidenav', () => {
    expect(component.collapsed()).toBe(false);
    component.onToggleSidenav();
    expect(component.collapsed()).toBe(true);
    component.onToggleSidenav();
    expect(component.collapsed()).toBe(false);
  });

  it('should collapse sidenav on nav item click when on small screen', () => {
    component.collapsed.set(false);
    vi.spyOn(window, 'innerWidth', 'get').mockReturnValue(600);
    component.onNavItemClicked();
    expect(component.collapsed()).toBe(true);
  });

  it('should keep sidenav expanded on nav item click when on large screen', () => {
    component.collapsed.set(false);
    vi.spyOn(window, 'innerWidth', 'get').mockReturnValue(1024);
    component.onNavItemClicked();
    expect(component.collapsed()).toBe(false);
  });

  it('should render the layout structure with breadcrumb', () => {
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    expect(compiled.querySelector('.layout-container')).toBeTruthy();
    expect(compiled.querySelector('app-header')).toBeTruthy();
    expect(compiled.querySelector('app-sidebar')).toBeTruthy();
    expect(compiled.querySelector('nz-sider')).toBeTruthy();
    expect(compiled.querySelector('app-breadcrumb')).toBeTruthy();
  });

  it('should inject ThemeService', () => {
    expect(component.themeService).toBeTruthy();
  });
});
