import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, ComponentRef } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { TranslateModule } from '@ngx-translate/core';
import { EmptyStateComponent } from './empty-state.component';

describe('EmptyStateComponent', () => {
  let component: EmptyStateComponent;
  let fixture: ComponentFixture<EmptyStateComponent>;
  let componentRef: ComponentRef<EmptyStateComponent>;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [EmptyStateComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(EmptyStateComponent);
    component = fixture.componentInstance;
    componentRef = fixture.componentRef;
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should have default icon of "inbox"', () => {
    expect(component.icon()).toBe('inbox');
  });

  it('should have default title of "No items"', () => {
    expect(component.title()).toBe('No items');
  });

  it('should have default empty message', () => {
    expect(component.message()).toBe('');
  });

  it('should display the icon element', () => {
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const icon = compiled.querySelector('.empty-icon');
    expect(icon).toBeTruthy();
    expect(component.icon()).toBe('inbox');
  });

  it('should display the title', () => {
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const title = compiled.querySelector('.empty-title');
    expect(title?.textContent?.trim()).toBe('No items');
  });

  it('should not display message when empty', () => {
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const message = compiled.querySelector('.empty-message');
    expect(message).toBeNull();
  });

  it('should display message when provided', () => {
    componentRef.setInput('message', 'Nothing here yet.');
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const message = compiled.querySelector('.empty-message');
    expect(message?.textContent?.trim()).toBe('Nothing here yet.');
  });

  it('should use custom icon', () => {
    componentRef.setInput('icon', 'database');
    expect(component.icon()).toBe('database');
  });

  it('should use custom title', () => {
    componentRef.setInput('title', 'No servers');
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const title = compiled.querySelector('.empty-title');
    expect(title?.textContent?.trim()).toBe('No servers');
  });
});
