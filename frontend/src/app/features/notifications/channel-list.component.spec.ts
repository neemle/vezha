import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { MatSnackBar } from '@angular/material/snack-bar';
import { MatDialog, MatDialogRef } from '@angular/material/dialog';
import { ChannelListComponent } from './channel-list.component';
import { NotificationService } from '../../core/api/notification.service';
import { NotificationChannel, TelegramLinkResponse } from '../../core/models/notification.model';

describe('ChannelListComponent', () => {
  let component: ChannelListComponent;
  let fixture: ComponentFixture<ChannelListComponent>;
  let notificationServiceSpy: any;
  let snackBarSpy: any;
  let dialogSpy: any;

  const mockChannels: NotificationChannel[] = [
    {
      id: 'ch-1',
      userId: 'user-1',
      type: 'Email',
      configJson: '{"email":"user@example.com"}',
      verified: true,
    },
    {
      id: 'ch-2',
      userId: 'user-1',
      type: 'Telegram',
      configJson: null,
      verified: false,
    },
  ];

  const mockTelegramLink: TelegramLinkResponse = {
    token: 'abc123',
    expiresAt: '2024-01-01T01:00:00Z',
  };

  beforeEach(async () => {
    notificationServiceSpy = {
      getChannels: vi.fn(),
      createChannel: vi.fn(),
      deleteChannel: vi.fn(),
      generateTelegramLink: vi.fn(),
    } as any;
    snackBarSpy = { open: vi.fn() } as any;
    dialogSpy = { open: vi.fn() } as any;

    notificationServiceSpy.getChannels.mockReturnValue(of(mockChannels));

    await TestBed.configureTestingModule({
      imports: [ChannelListComponent],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: NotificationService, useValue: notificationServiceSpy },
        { provide: MatSnackBar, useValue: snackBarSpy },
        { provide: MatDialog, useValue: dialogSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(ChannelListComponent);
    component = fixture.componentInstance;
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should load channels on init', () => {
    component.ngOnInit();
    expect(notificationServiceSpy.getChannels).toHaveBeenCalled();
    expect(component.channels()).toEqual(mockChannels);
    expect(component.loading()).toBe(false);
  });

  it('should handle channels loading error with HttpErrorResponse', () => {
    const httpError = new HttpErrorResponse({ status: 500, statusText: 'Error' });
    notificationServiceSpy.getChannels.mockReturnValue(throwError(() => httpError));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load channels: Error');
    expect(component.loading()).toBe(false);
  });

  it('should handle channels loading error with generic error', () => {
    notificationServiceSpy.getChannels.mockReturnValue(throwError(() => new Error('fail')));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load channels.');
  });

  it('should not create channel when type is empty', () => {
    component.newChannelType = '';
    component.onCreate();
    expect(notificationServiceSpy.createChannel).not.toHaveBeenCalled();
  });

  it('should create channel and reload on success', () => {
    notificationServiceSpy.createChannel.mockReturnValue(of(mockChannels[0]));

    component.newChannelType = 'Email';
    component.newChannelConfig = '{"email":"new@example.com"}';
    component.onCreate();

    expect(notificationServiceSpy.createChannel).toHaveBeenCalledWith({
      type: 'Email',
      configJson: '{"email":"new@example.com"}',
    });
    expect(component.creating()).toBe(false);
    expect(component.showCreateForm()).toBe(false);
    expect(component.newChannelType).toBe('');
    expect(component.newChannelConfig).toBe('');
    expect(snackBarSpy.open).toHaveBeenCalledWith('Channel created', 'Close', { duration: 3000 });
  });

  it('should pass undefined configJson when config is empty', () => {
    notificationServiceSpy.createChannel.mockReturnValue(of(mockChannels[0]));

    component.newChannelType = 'Telegram';
    component.newChannelConfig = '';
    component.onCreate();

    expect(notificationServiceSpy.createChannel).toHaveBeenCalledWith({
      type: 'Telegram',
      configJson: undefined,
    });
  });

  it('should handle channel creation error', () => {
    const httpError = new HttpErrorResponse({
      error: { error: 'Invalid config' },
      status: 400,
      statusText: 'Bad Request',
    });
    notificationServiceSpy.createChannel.mockReturnValue(throwError(() => httpError));

    component.newChannelType = 'Email';
    component.newChannelConfig = 'bad';
    component.onCreate();

    expect(component.creating()).toBe(false);
    expect(snackBarSpy.open).toHaveBeenCalledWith('Invalid config', 'Close', { duration: 5000 });
  });

  it('should open confirm dialog on delete', () => {
    const dialogRef = { afterClosed: vi.fn() } as any;
    dialogRef.afterClosed.mockReturnValue(of(true));
    dialogSpy.open.mockReturnValue(dialogRef as MatDialogRef<unknown>);
    notificationServiceSpy.deleteChannel.mockReturnValue(of(undefined));

    component.onDelete(mockChannels[0]);

    expect(dialogSpy.open).toHaveBeenCalled();
    expect(notificationServiceSpy.deleteChannel).toHaveBeenCalledWith('ch-1');
    expect(snackBarSpy.open).toHaveBeenCalledWith('Channel deleted', 'Close', { duration: 3000 });
  });

  it('should not delete when dialog is cancelled', () => {
    const dialogRef = { afterClosed: vi.fn() } as any;
    dialogRef.afterClosed.mockReturnValue(of(false));
    dialogSpy.open.mockReturnValue(dialogRef as MatDialogRef<unknown>);

    component.onDelete(mockChannels[0]);

    expect(notificationServiceSpy.deleteChannel).not.toHaveBeenCalled();
  });

  it('should handle delete error', () => {
    const dialogRef = { afterClosed: vi.fn() } as any;
    dialogRef.afterClosed.mockReturnValue(of(true));
    dialogSpy.open.mockReturnValue(dialogRef as MatDialogRef<unknown>);
    notificationServiceSpy.deleteChannel.mockReturnValue(throwError(() => new Error('fail')));

    component.onDelete(mockChannels[0]);

    expect(snackBarSpy.open).toHaveBeenCalledWith('Failed to delete channel', 'Close', { duration: 5000 });
  });

  it('should generate telegram link', () => {
    notificationServiceSpy.generateTelegramLink.mockReturnValue(of(mockTelegramLink));

    component.generateTelegramLink();

    expect(notificationServiceSpy.generateTelegramLink).toHaveBeenCalled();
    expect(component.telegramLink()).toEqual(mockTelegramLink);
  });

  it('should handle telegram link generation error', () => {
    const httpError = new HttpErrorResponse({ status: 500, statusText: 'Error' });
    notificationServiceSpy.generateTelegramLink.mockReturnValue(throwError(() => httpError));

    component.generateTelegramLink();

    expect(snackBarSpy.open).toHaveBeenCalledWith('Failed to generate link', 'Close', { duration: 5000 });
  });

  it('should start with null telegram link', () => {
    expect(component.telegramLink()).toBeNull();
  });
});
