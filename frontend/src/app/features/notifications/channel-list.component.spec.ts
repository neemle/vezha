import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { TranslateModule } from '@ngx-translate/core';
import { ChannelListComponent } from './channel-list.component';
import { NotificationService } from '../../core/api/notification.service';
import { NotificationChannel, TelegramLinkResponse } from '../../core/models/notification.model';

describe('ChannelListComponent', () => {
  let component: ChannelListComponent;
  let fixture: ComponentFixture<ChannelListComponent>;
  let notificationServiceSpy: any;
  let messageSpy: any;
  let modalConfirmSpy: ReturnType<typeof vi.fn>;

  const mockChannels: NotificationChannel[] = [
    {
      id: 'ch-1',
      userId: 'user-1',
      type: 'Email',
      configJson: '{"email":"user@example.com"}',
      displayName: null,
      verified: true,
    },
    {
      id: 'ch-2',
      userId: 'user-1',
      type: 'Telegram',
      configJson: null,
      displayName: null,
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
      updateDisplayName: vi.fn(),
      deleteChannel: vi.fn(),
      generateTelegramLink: vi.fn(),
      sendVerifyOtp: vi.fn(),
      verifyChannelOtp: vi.fn(),
    };
    messageSpy = { success: vi.fn(), error: vi.fn() };

    notificationServiceSpy.getChannels.mockReturnValue(of(mockChannels));

    await TestBed.configureTestingModule({
      imports: [ChannelListComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: NotificationService, useValue: notificationServiceSpy },
        { provide: NzMessageService, useValue: messageSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(ChannelListComponent);
    component = fixture.componentInstance;

    // Access the modal service from the component's injector and spy on confirm
    const modalService = (component as any).modal as NzModalService;
    modalConfirmSpy = vi.fn();
    (modalService as any).confirm = modalConfirmSpy;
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
    component.newChannelEmail = 'new@example.com';
    component.onCreate();

    expect(notificationServiceSpy.createChannel).toHaveBeenCalledWith({
      type: 'Email',
      email: 'new@example.com',
      displayName: undefined,
    });
    expect(component.creating()).toBe(false);
    expect(component.showCreateForm()).toBe(false);
    expect(component.newChannelType).toBe('');
    expect(component.newChannelEmail).toBe('');
    expect(messageSpy.success).toHaveBeenCalledWith('Channel created');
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
    component.newChannelEmail = 'bad@test.com';
    component.onCreate();

    expect(component.creating()).toBe(false);
    expect(messageSpy.error).toHaveBeenCalledWith('Invalid config');
  });

  it('should open confirm modal on delete', () => {
    component.onDelete(mockChannels[0]);

    expect(modalConfirmSpy).toHaveBeenCalledWith(
      expect.objectContaining({ nzTitle: 'Delete Channel', nzOkDanger: true }),
    );
  });

  it('names the channel type in the delete confirmation as text (a string nzContent is HTML, VEZHA-169)', () => {
    component.onDelete({ ...mockChannels[0], type: '<img src=x onerror=alert(1)>' });

    const html = modalConfirmSpy.mock.calls[0][0].nzContent as string;
    expect(html).not.toMatch(/<img/i);
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;');

    modalConfirmSpy.mockClear();
    component.onDelete(mockChannels[0]);
    expect(modalConfirmSpy.mock.calls[0][0].nzContent).toBe(
      'Are you sure you want to delete this Email channel?',
    );
  });

  it('should delete channel when confirm callback is invoked', () => {
    notificationServiceSpy.deleteChannel.mockReturnValue(of(undefined));

    modalConfirmSpy.mockImplementation((opts: Record<string, unknown>) => {
      if (typeof opts['nzOnOk'] === 'function') {
        (opts['nzOnOk'] as () => void)();
      }
    });

    component.onDelete(mockChannels[0]);

    expect(notificationServiceSpy.deleteChannel).toHaveBeenCalledWith('ch-1');
    expect(messageSpy.success).toHaveBeenCalledWith('Channel deleted');
  });

  it('should handle delete error', () => {
    notificationServiceSpy.deleteChannel.mockReturnValue(throwError(() => new Error('fail')));

    modalConfirmSpy.mockImplementation((opts: Record<string, unknown>) => {
      if (typeof opts['nzOnOk'] === 'function') {
        (opts['nzOnOk'] as () => void)();
      }
    });

    component.onDelete(mockChannels[0]);

    expect(messageSpy.error).toHaveBeenCalledWith('Failed to delete channel');
  });

  it('should generate telegram link', () => {
    notificationServiceSpy.generateTelegramLink.mockReturnValue(of(mockTelegramLink));

    component.generateTelegramLink();

    expect(notificationServiceSpy.generateTelegramLink).toHaveBeenCalled();
    expect(component.telegramLink()).toEqual(mockTelegramLink);
  });

  it('should handle telegram link generation error', () => {
    notificationServiceSpy.generateTelegramLink.mockReturnValue(throwError(() => new Error('fail')));

    component.generateTelegramLink();

    expect(messageSpy.error).toHaveBeenCalledWith('Failed to generate link');
  });

  it('should start with null telegram link', () => {
    expect(component.telegramLink()).toBeNull();
  });

  it('should start link polling after generating telegram link', () => {
    vi.useFakeTimers();
    notificationServiceSpy.generateTelegramLink.mockReturnValue(of(mockTelegramLink));

    component.ngOnInit();
    component.generateTelegramLink();

    expect(component.telegramLink()).toEqual(mockTelegramLink);

    // Polling should fire after 3 seconds
    const updatedChannels: NotificationChannel[] = [
      ...mockChannels,
      {
        id: 'ch-3',
        userId: 'user-1',
        type: 'Telegram',
        configJson: '{"chat_id":12345}',
        displayName: null,
        verified: true,
      },
    ];
    notificationServiceSpy.getChannels.mockReturnValue(of(updatedChannels));

    vi.advanceTimersByTime(3000);

    // Token should be dismissed since new verified Telegram appeared
    expect(component.telegramLink()).toBeNull();
    expect(messageSpy.success).toHaveBeenCalledWith('Telegram linked successfully');

    component.ngOnDestroy();
    vi.useRealTimers();
  });

  it('should stop polling on destroy', () => {
    vi.useFakeTimers();
    notificationServiceSpy.generateTelegramLink.mockReturnValue(of(mockTelegramLink));

    component.ngOnInit();
    component.generateTelegramLink();
    component.ngOnDestroy();

    // Reset mock call count
    notificationServiceSpy.getChannels.mockClear();

    vi.advanceTimersByTime(3000);

    // Should not have polled after destroy
    expect(notificationServiceSpy.getChannels).not.toHaveBeenCalled();

    vi.useRealTimers();
  });

  it('should show alias edit modal for telegram channels', () => {
    // Reset the mock to ensure clean state for assertion
    modalConfirmSpy.mockImplementation(vi.fn() as any);
    component.editAlias(mockChannels[1]);
    expect(modalConfirmSpy).toHaveBeenCalledWith(
      expect.objectContaining({ nzTitle: 'Set Display Alias' }),
    );
  });
});
