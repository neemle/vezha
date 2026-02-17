import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { MAT_DIALOG_DATA, MatDialogRef } from '@angular/material/dialog';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { ConfirmDialogComponent, ConfirmDialogData } from './confirm-dialog.component';

describe('ConfirmDialogComponent', () => {
  let component: ConfirmDialogComponent;
  let fixture: ComponentFixture<ConfirmDialogComponent>;
  let dialogRefSpy: any;

  const dialogData: ConfirmDialogData = {
    title: 'Confirm Delete',
    message: 'Are you sure?',
    confirmLabel: 'Delete',
    cancelLabel: 'Cancel',
  };

  beforeEach(async () => {
    dialogRefSpy = { close: vi.fn() } as any;

    await TestBed.configureTestingModule({
      imports: [ConfirmDialogComponent],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        { provide: MAT_DIALOG_DATA, useValue: dialogData },
        { provide: MatDialogRef, useValue: dialogRefSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(ConfirmDialogComponent);
    component = fixture.componentInstance;
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should have dialog data injected', () => {
    expect(component.data.title).toBe('Confirm Delete');
    expect(component.data.message).toBe('Are you sure?');
    expect(component.data.confirmLabel).toBe('Delete');
    expect(component.data.cancelLabel).toBe('Cancel');
  });

  it('should have dialogRef injected', () => {
    expect(component.dialogRef).toBeTruthy();
  });

  it('should display the title', () => {
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const title = compiled.querySelector('[mat-dialog-title]');
    expect(title?.textContent?.trim()).toBe('Confirm Delete');
  });

  it('should display the message', () => {
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const content = compiled.querySelector('mat-dialog-content p');
    expect(content?.textContent?.trim()).toBe('Are you sure?');
  });

  it('should close with false when cancel button is clicked', () => {
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const cancelButton = compiled.querySelectorAll('button')[0];
    cancelButton.click();
    expect(dialogRefSpy.close).toHaveBeenCalledWith(false);
  });

  it('should close with true when confirm button is clicked', () => {
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const buttons = compiled.querySelectorAll('button');
    const confirmButton = buttons[buttons.length - 1];
    confirmButton.click();
    expect(dialogRefSpy.close).toHaveBeenCalledWith(true);
  });
});
