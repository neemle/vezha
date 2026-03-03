import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { ThemeService, ThemeChoice, ResolvedTheme } from './theme.service';

describe('ThemeService', () => {
  let service: ThemeService;
  let lightLink: HTMLLinkElement;
  let darkLink: HTMLLinkElement;

  beforeEach(() => {
    localStorage.clear();

    lightLink = document.createElement('link');
    lightLink.id = 'theme-light';
    lightLink.setAttribute('disabled', 'true');
    document.head.appendChild(lightLink);

    darkLink = document.createElement('link');
    darkLink.id = 'theme-dark';
    darkLink.setAttribute('disabled', 'true');
    document.head.appendChild(darkLink);

    document.documentElement.removeAttribute('data-theme');

    TestBed.configureTestingModule({
      providers: [provideZonelessChangeDetection()],
    });

    service = TestBed.inject(ThemeService);
  });

  afterEach(() => {
    lightLink.remove();
    darkLink.remove();
    localStorage.clear();
    document.documentElement.removeAttribute('data-theme');
  });

  it('should be created', () => {
    expect(service).toBeTruthy();
  });

  it('should default to system choice', () => {
    expect(service.choice()).toBe('system');
  });

  it('should resolve system to dark when OS prefers dark', () => {
    service.systemPrefersDark.set(true);
    expect(service.resolved()).toBe('dark');
  });

  it('should resolve system to light when OS prefers light', () => {
    service.systemPrefersDark.set(false);
    expect(service.resolved()).toBe('light');
  });

  it('should resolve explicit light choice', () => {
    service.setTheme('light');
    expect(service.resolved()).toBe('light');
  });

  it('should resolve explicit dark choice', () => {
    service.setTheme('dark');
    expect(service.resolved()).toBe('dark');
  });

  it('should persist choice to localStorage', () => {
    service.setTheme('dark');
    expect(localStorage.getItem('vezha_theme')).toBe('dark');
  });

  it('should apply dark theme to DOM', () => {
    service.setTheme('dark');
    TestBed.flushEffects();

    expect(
      document.documentElement.getAttribute('data-theme'),
    ).toBe('dark');
  });

  it('should apply light theme to DOM', () => {
    service.setTheme('light');
    TestBed.flushEffects();

    expect(
      document.documentElement.getAttribute('data-theme'),
    ).toBe('light');
  });

  it('should enable dark link and disable light link for dark theme', () => {
    service.setTheme('dark');
    TestBed.flushEffects();

    expect(darkLink.hasAttribute('disabled')).toBe(false);
    expect(lightLink.hasAttribute('disabled')).toBe(true);
  });

  it('should enable light link and disable dark link for light theme', () => {
    service.setTheme('light');
    TestBed.flushEffects();

    expect(lightLink.hasAttribute('disabled')).toBe(false);
    expect(darkLink.hasAttribute('disabled')).toBe(true);
  });

  it('should expose ThemeChoice and ResolvedTheme types', () => {
    const choice: ThemeChoice = 'system';
    const resolved: ResolvedTheme = 'dark';
    expect(choice).toBe('system');
    expect(resolved).toBe('dark');
  });
});

describe('ThemeService with localStorage', () => {
  let lightLink: HTMLLinkElement;
  let darkLink: HTMLLinkElement;

  beforeEach(() => {
    lightLink = document.createElement('link');
    lightLink.id = 'theme-light';
    lightLink.setAttribute('disabled', 'true');
    document.head.appendChild(lightLink);

    darkLink = document.createElement('link');
    darkLink.id = 'theme-dark';
    darkLink.setAttribute('disabled', 'true');
    document.head.appendChild(darkLink);
  });

  afterEach(() => {
    lightLink.remove();
    darkLink.remove();
    localStorage.clear();
    document.documentElement.removeAttribute('data-theme');
  });

  it('should load light choice from localStorage', () => {
    localStorage.setItem('vezha_theme', 'light');

    TestBed.resetTestingModule();
    TestBed.configureTestingModule({
      providers: [provideZonelessChangeDetection()],
    });

    const svc = TestBed.inject(ThemeService);
    expect(svc.choice()).toBe('light');
  });

  it('should default to system for invalid localStorage value', () => {
    localStorage.setItem('vezha_theme', 'invalid');

    TestBed.resetTestingModule();
    TestBed.configureTestingModule({
      providers: [provideZonelessChangeDetection()],
    });

    const svc = TestBed.inject(ThemeService);
    expect(svc.choice()).toBe('system');
  });
});
