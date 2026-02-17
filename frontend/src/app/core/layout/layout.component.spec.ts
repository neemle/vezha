import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { LayoutComponent } from './layout.component';

describe('LayoutComponent', () => {
  let component: LayoutComponent;
  let fixture: ComponentFixture<LayoutComponent>;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [LayoutComponent],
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

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should start with sidenav open', () => {
    expect(component.sidenavOpen()).toBe(true);
  });

  it('should toggle sidenav on onToggleSidenav', () => {
    expect(component.sidenavOpen()).toBe(true);
    component.onToggleSidenav();
    expect(component.sidenavOpen()).toBe(false);
    component.onToggleSidenav();
    expect(component.sidenavOpen()).toBe(true);
  });

  it('should close sidenav on nav item click when on small screen', () => {
    component.sidenavOpen.set(true);
    vi.spyOn(window, 'innerWidth', 'get').mockReturnValue(600);
    component.onNavItemClicked();
    expect(component.sidenavOpen()).toBe(false);
  });

  it('should keep sidenav open on nav item click when on large screen', () => {
    component.sidenavOpen.set(true);
    vi.spyOn(window, 'innerWidth', 'get').mockReturnValue(1024);
    component.onNavItemClicked();
    expect(component.sidenavOpen()).toBe(true);
  });

  it('should render the layout structure', () => {
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    expect(compiled.querySelector('.layout-container')).toBeTruthy();
    expect(compiled.querySelector('app-header')).toBeTruthy();
    expect(compiled.querySelector('app-sidebar')).toBeTruthy();
    expect(compiled.querySelector('mat-sidenav-container')).toBeTruthy();
  });
});
