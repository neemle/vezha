import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { LoadingSpinnerComponent } from './loading-spinner.component';
import { ComponentRef } from '@angular/core';

describe('LoadingSpinnerComponent', () => {
  let component: LoadingSpinnerComponent;
  let fixture: ComponentFixture<LoadingSpinnerComponent>;
  let componentRef: ComponentRef<LoadingSpinnerComponent>;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [LoadingSpinnerComponent],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(LoadingSpinnerComponent);
    component = fixture.componentInstance;
    componentRef = fixture.componentRef;
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should have default diameter of 48', () => {
    expect(component.diameter()).toBe(48);
  });

  it('should have default empty message', () => {
    expect(component.message()).toBe('');
  });

  it('should render mat-spinner', () => {
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const spinner = compiled.querySelector('mat-spinner');
    expect(spinner).toBeTruthy();
  });

  it('should not render message when empty', () => {
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const message = compiled.querySelector('.spinner-message');
    expect(message).toBeNull();
  });

  it('should render message when provided', () => {
    componentRef.setInput('message', 'Loading...');
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const message = compiled.querySelector('.spinner-message');
    expect(message?.textContent?.trim()).toBe('Loading...');
  });

  it('should use custom diameter', () => {
    componentRef.setInput('diameter', 24);
    expect(component.diameter()).toBe(24);
  });
});
