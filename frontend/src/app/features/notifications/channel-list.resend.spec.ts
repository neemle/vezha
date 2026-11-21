import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { HttpErrorResponse, provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { Subject, of, throwError } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { ChannelListComponent } from './channel-list.component';
import { NotificationService } from '../../core/api/notification.service';
import { NotificationChannel } from '../../core/models/notification.model';
import en from '../../../../public/assets/i18n/en.json';
import uk from '../../../../public/assets/i18n/uk.json';

/**
 * VEZHA-202: after a verification lockout the page offers a way to get a new code, but ONLY for
 * the lockout a new code clears. Read from the backend (`send_channel_otp` / `verify_channel_otp`):
 *
 * - 429 0x00060018, the stored code's 5 attempts are used up: send-otp stores a fresh code and
 *   resets the count -> a "send a new code" button is shown;
 * - 429 0x0006001B, the 25-failure 24 h lock: send-otp refuses a locked channel with the same 429
 *   -> the locked note is shown WITHOUT a button (it would always fail);
 * - 400 0x0006000F on send-otp, a code was mailed under 2 minutes ago: not a lockout, the same
 *   request works a little later -> the button stays and the page says to wait.
 */
describe('ChannelListComponent resend after a lockout (VEZHA-202)', () => {
  const USED_UP = '0x00060018';
  const LOCKED = '0x0006001B';
  const RESEND_GUARD = '0x0006000F';
  const BACKEND_TEXT = 'backend english text';

  const emailChannel: NotificationChannel = {
    id: 'ch-email',
    userId: 'user-1',
    type: 'Email',
    configJson: '{"email":"a@example.com"}',
    displayName: null,
    verified: false,
  };
  const otherEmailChannel: NotificationChannel = { ...emailChannel, id: 'ch-email-2' };

  let fixture: ComponentFixture<ChannelListComponent>;
  let component: ChannelListComponent;
  let service: Record<string, ReturnType<typeof vi.fn>>;
  let message: { success: ReturnType<typeof vi.fn>; error: ReturnType<typeof vi.fn> };

  function apiError(code: string, status: number) {
    return new HttpErrorResponse({ error: { error: BACKEND_TEXT, code }, status });
  }

  const el = () => fixture.nativeElement as HTMLElement;
  const resendButtons = () => el().querySelectorAll<HTMLButtonElement>('.resend-code');
  const lastError = () => message.error.mock.calls.at(-1)?.[0] as string;

  /** The verify-otp attempt that gets the 429 `code` for ch-email, then the page re-renders. */
  function failVerify(code: string, status = 429): void {
    component.verifyingChannelId = 'ch-email';
    component.otpCode = '000000';
    service['verifyChannelOtp'].mockReturnValue(throwError(() => apiError(code, status)));
    component.verifyOtp('ch-email');
    // verifyingChannelId is a plain field, not a signal: mark the view for the re-render
    fixture.changeDetectorRef.markForCheck();
    fixture.detectChanges();
  }

  beforeEach(async () => {
    service = {
      getChannels: vi.fn().mockReturnValue(of([emailChannel, otherEmailChannel])),
      createChannel: vi.fn(),
      sendVerifyOtp: vi.fn(),
      verifyChannelOtp: vi.fn(),
    };
    message = { success: vi.fn(), error: vi.fn() };

    await TestBed.configureTestingModule({
      imports: [ChannelListComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: NotificationService, useValue: service },
        { provide: NzMessageService, useValue: message },
      ],
    }).compileComponents();

    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', en);
    translate.setTranslation('uk', uk);
    translate.use('en');

    fixture = TestBed.createComponent(ChannelListComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
  });

  describe('acceptance: a locked-out channel can request a new code from the UI', () => {
    // DOM and service only (no new component API), so the same test runs against the page as it
    // was before VEZHA-202, where it fails: after 0x00060018 the code box stayed open with only a
    // Verify button and the user could not ask for a new code.
    it('after 0x00060018 a click on the new-code button calls send-otp for that channel', () => {
      failVerify(USED_UP);
      service['sendVerifyOtp'].mockReturnValue(of({ message: 'sent' }));

      const button = el().querySelector<HTMLButtonElement>('.resend-code');
      expect(button).not.toBeNull();
      button?.click();

      expect(service['sendVerifyOtp']).toHaveBeenCalledWith('ch-email');
    });
  });

  describe('which lockout gets a button', () => {
    it('the used-up code (0x00060018) shows its note and ONE send-a-new-code button', () => {
      failVerify(USED_UP);

      expect(resendButtons().length).toBe(1);
      expect(resendButtons()[0].textContent).toContain(en.notifications.sendNewCode);
      expect(el().querySelector('.verify-used-up')?.textContent).toContain(
        en.notifications.limit.attemptsNote,
      );
      // the dead code box is gone and the 24 h note is not shown
      expect(el().querySelectorAll('.otp-input').length).toBe(0);
      expect(el().querySelectorAll('.verify-locked').length).toBe(0);
      expect(component.needsNewCode('ch-email')).toBe(true);
      expect(component.isLocked('ch-email')).toBe(false);
      expect(component.verifyingChannelId).toBe('');
      expect(component.otpCode).toBe('');
      expect(lastError()).toBe(en.notifications.limit.attempts);
    });

    it('the 24 h lock (0x0006001B) shows the locked note and NO button (a resend would be refused)', () => {
      failVerify(LOCKED);

      expect(el().querySelectorAll('.verify-locked').length).toBe(1);
      expect(resendButtons().length).toBe(0);
      expect(el().querySelectorAll('.otp-input').length).toBe(0);
      // the other channel keeps its ordinary send button, which is not the resend button
      expect(el().querySelectorAll('.verify-section button').length).toBe(1);
      expect(component.needsNewCode('ch-email')).toBe(false);
    });

    it('the lock wins when both are learned: a used-up code, then the lock, has no button', () => {
      failVerify(USED_UP);
      expect(resendButtons().length).toBe(1);

      failVerify(LOCKED);

      expect(resendButtons().length).toBe(0);
      expect(el().querySelectorAll('.verify-locked').length).toBe(1);
      expect(component.needsNewCode('ch-email')).toBe(false);
    });

    it('a send refused with the 24 h lock shows the note, not the resend button', () => {
      failVerify(USED_UP);
      service['sendVerifyOtp'].mockReturnValue(throwError(() => apiError(LOCKED, 429)));
      resendButtons()[0].click();
      fixture.detectChanges();

      expect(resendButtons().length).toBe(0);
      expect(el().querySelectorAll('.verify-locked').length).toBe(1);
      expect(lastError()).toBe(en.notifications.limit.locked);
    });

    it('only the channel that was used up gets the button', () => {
      failVerify(USED_UP);

      expect(component.needsNewCode('ch-email-2')).toBe(false);
      expect(resendButtons().length).toBe(1);
    });

    it.each([400, 403, 404, 500])(
      'a %i carrying 0x00060018 is not the used-up answer: no button, code box stays',
      (status) => {
        failVerify(USED_UP, status);

        expect(resendButtons().length).toBe(0);
        expect(component.needsNewCode('ch-email')).toBe(false);
        expect(component.verifyingChannelId).toBe('ch-email');
        expect(lastError()).toBe(BACKEND_TEXT);
      },
    );

    it('a wrong code (400 0x00060014) leaves the code box open; the used-up button is not shown', () => {
      failVerify('0x00060014', 400);

      expect(resendButtons().length).toBe(0);
      expect(el().querySelectorAll('.otp-input').length).toBe(1);
      expect(lastError()).toBe(BACKEND_TEXT);
    });
  });

  // QA decision (VEZHA-202): the backend answers a wrong, an expired (over 10 minutes) and a
  // missing code with the same 400 0x00060014, so the page cannot tell them apart. A new code
  // helps in two of the three and harms nobody in the third, so the open code box gets a
  // "send a new code" link after that answer (before, an expired code left the box open with no
  // way to a new code until the page was reloaded).
  describe('after a wrong or expired code (400 0x00060014) the code box offers a new code', () => {
    const WRONG = '0x00060014';
    const links = () => el().querySelectorAll<HTMLButtonElement>('.resend-link');

    it('shows ONE link beside the open code box, once, with a single toast', () => {
      failVerify(WRONG, 400);

      expect(links().length).toBe(1);
      expect(links()[0].textContent).toContain(en.notifications.sendNewCode);
      expect(el().querySelectorAll('.otp-input').length).toBe(1);
      expect(resendButtons().length).toBe(0);
      expect(component.codeWasRejected('ch-email')).toBe(true);
      expect(component.codeWasRejected('ch-email-2')).toBe(false);
      expect(message.error).toHaveBeenCalledTimes(1);
    });

    it('is not shown before any code was rejected', () => {
      component.verifyingChannelId = 'ch-email';
      fixture.changeDetectorRef.markForCheck();
      fixture.detectChanges();

      expect(el().querySelectorAll('.otp-input').length).toBe(1);
      expect(links().length).toBe(0);
    });

    it('a click sends a new code for that channel; on success the link is gone and the box is fresh', () => {
      failVerify(WRONG, 400);
      service['sendVerifyOtp'].mockReturnValue(of({ message: 'sent' }));

      links()[0].click();
      fixture.changeDetectorRef.markForCheck();
      fixture.detectChanges();

      expect(service['sendVerifyOtp']).toHaveBeenCalledTimes(1);
      expect(service['sendVerifyOtp']).toHaveBeenCalledWith('ch-email');
      expect(links().length).toBe(0);
      expect(el().querySelectorAll('.otp-input').length).toBe(1);
      expect(component.otpCode).toBe('');
      expect(message.success).toHaveBeenCalledTimes(1);
    });

    it('in flight the link is disabled and a second send is not made', () => {
      failVerify(WRONG, 400);
      const pending = new Subject<{ message: string }>();
      service['sendVerifyOtp'].mockReturnValue(pending);

      links()[0].click();
      fixture.detectChanges();
      expect(links()[0].disabled).toBe(true);
      component.sendOtp(emailChannel);

      expect(service['sendVerifyOtp']).toHaveBeenCalledTimes(1);
    });

    it('a resend refused as "wait" keeps the link and says to wait', () => {
      failVerify(WRONG, 400);
      service['sendVerifyOtp'].mockReturnValue(throwError(() => apiError(RESEND_GUARD, 400)));

      links()[0].click();
      fixture.detectChanges();

      expect(lastError()).toBe(en.notifications.limit.resendWait);
      expect(links().length).toBe(1);
      expect(el().querySelectorAll('.otp-input').length).toBe(1);
    });

    it('only the exact 400 0x00060014 adds the link: other codes and other statuses do not', () => {
      failVerify('0x00FF0006', 400);
      expect(links().length).toBe(0);
      failVerify(WRONG, 500);
      expect(links().length).toBe(0);
      failVerify(WRONG, 429);
      expect(links().length).toBe(0);
    });

    it('a used-up code replaces the link by the used-up note and button', () => {
      failVerify(WRONG, 400);
      expect(links().length).toBe(1);

      failVerify(USED_UP);

      expect(links().length).toBe(0);
      expect(resendButtons().length).toBe(1);
      expect(component.codeWasRejected('ch-email')).toBe(false);
    });

    it('the 24 h lock removes the link and shows no button at all', () => {
      failVerify(WRONG, 400);

      failVerify(LOCKED);

      expect(links().length).toBe(0);
      expect(resendButtons().length).toBe(0);
      expect(el().querySelectorAll('.verify-locked').length).toBe(1);
      expect(component.codeWasRejected('ch-email')).toBe(false);
    });

    it('verifying the channel drops the mark', () => {
      failVerify(WRONG, 400);
      service['verifyChannelOtp'].mockReturnValue(of({ ...emailChannel, verified: true }));
      component.otpCode = '123456';
      component.verifyOtp('ch-email');

      expect(component.codeWasRejected('ch-email')).toBe(false);
    });

    it('the link is a real button with a text label (not icon-only) in uk too', () => {
      TestBed.inject(TranslateService).use('uk');
      failVerify(WRONG, 400);

      expect(links()[0].tagName).toBe('BUTTON');
      expect(links()[0].textContent?.trim()).toContain(uk.notifications.sendNewCode);
    });
  });

  describe('sending a new code', () => {
    it('success: the button is gone, the code box opens, the success toast shows once', () => {
      failVerify(USED_UP);
      service['sendVerifyOtp'].mockReturnValue(of({ message: 'sent' }));

      resendButtons()[0].click();
      fixture.detectChanges();

      expect(service['sendVerifyOtp']).toHaveBeenCalledTimes(1);
      expect(service['sendVerifyOtp']).toHaveBeenCalledWith('ch-email');
      expect(resendButtons().length).toBe(0);
      expect(el().querySelectorAll('.verify-used-up').length).toBe(0);
      expect(el().querySelectorAll('.otp-input').length).toBe(1);
      expect(component.needsNewCode('ch-email')).toBe(false);
      expect(component.verifyingChannelId).toBe('ch-email');
      expect(message.success).toHaveBeenCalledTimes(1);
    });

    it('success clears a lock entry too (the 24 h lock had ended on the backend)', () => {
      component.lockedChannelIds.set(new Map([['ch-email', Date.now() + 60_000]]));
      service['sendVerifyOtp'].mockReturnValue(of({ message: 'sent' }));

      component.sendOtp(emailChannel);

      expect(component.isLocked('ch-email')).toBe(false);
      expect(component.lockedChannelIds().has('ch-email')).toBe(false);
    });

    it('success clears only the sent channel, not a lock on another one', () => {
      component.lockedChannelIds.set(
        new Map([
          ['ch-email', Date.now() + 60_000],
          ['ch-email-2', Date.now() + 60_000],
        ]),
      );
      service['sendVerifyOtp'].mockReturnValue(of({ message: 'sent' }));

      component.sendOtp(emailChannel);

      expect(component.isLocked('ch-email')).toBe(false);
      expect(component.isLocked('ch-email-2')).toBe(true);
    });

    it('after a new code is used up again, the button comes back', () => {
      failVerify(USED_UP);
      service['sendVerifyOtp'].mockReturnValue(of({ message: 'sent' }));
      resendButtons()[0].click();
      fixture.detectChanges();
      expect(resendButtons().length).toBe(0);

      failVerify(USED_UP);

      expect(resendButtons().length).toBe(1);
    });

    it('in flight: the button is disabled, and a second send is not made', () => {
      failVerify(USED_UP);
      const pending = new Subject<{ message: string }>();
      service['sendVerifyOtp'].mockReturnValue(pending);

      resendButtons()[0].click();
      fixture.detectChanges();

      expect(component.sendingOtp()).toBe(true);
      expect(resendButtons()[0].disabled).toBe(true);

      // a click that reaches the handler anyway (before the disabled state rendered)
      component.sendOtp(emailChannel);
      component.sendOtp(emailChannel);
      expect(service['sendVerifyOtp']).toHaveBeenCalledTimes(1);

      pending.next({ message: 'sent' });
      pending.complete();
      fixture.detectChanges();

      expect(component.sendingOtp()).toBe(false);
      expect(service['sendVerifyOtp']).toHaveBeenCalledTimes(1);
      expect(message.success).toHaveBeenCalledTimes(1);
    });

    it('in flight, a failed send enables the button again and keeps it', () => {
      failVerify(USED_UP);
      const pending = new Subject<{ message: string }>();
      service['sendVerifyOtp'].mockReturnValue(pending);
      resendButtons()[0].click();
      fixture.detectChanges();
      expect(resendButtons()[0].disabled).toBe(true);

      pending.error(apiError(RESEND_GUARD, 400));
      fixture.detectChanges();

      expect(resendButtons().length).toBe(1);
      expect(resendButtons()[0].disabled).toBe(false);
    });
  });

  describe('resend guard 0x0006000F ("please wait")', () => {
    it('shows the wait message, keeps the button, and does not lock', () => {
      failVerify(USED_UP);
      service['sendVerifyOtp'].mockReturnValue(throwError(() => apiError(RESEND_GUARD, 400)));

      resendButtons()[0].click();
      fixture.detectChanges();

      expect(lastError()).toBe(en.notifications.limit.resendWait);
      expect(lastError()).not.toBe(BACKEND_TEXT);
      expect(resendButtons().length).toBe(1);
      expect(component.isLocked('ch-email')).toBe(false);
      expect(component.needsNewCode('ch-email')).toBe(true);
      expect(message.error).toHaveBeenCalledTimes(2); // the verify toast, then this one
    });

    it('shows the wait message on the ordinary send button too', () => {
      service['sendVerifyOtp'].mockReturnValue(throwError(() => apiError(RESEND_GUARD, 400)));

      component.sendOtp(emailChannel);

      expect(lastError()).toBe(en.notifications.limit.resendWait);
      expect(component.verifyingChannelId).toBe('');
    });

    it('is shown in uk when the language is uk', () => {
      TestBed.inject(TranslateService).use('uk');
      service['sendVerifyOtp'].mockReturnValue(throwError(() => apiError(RESEND_GUARD, 400)));

      component.sendOtp(emailChannel);

      expect(lastError()).toBe(uk.notifications.limit.resendWait);
    });

    it('is read from a 400 only: the same code on a 429 keeps the backend text', () => {
      service['sendVerifyOtp'].mockReturnValue(throwError(() => apiError(RESEND_GUARD, 429)));

      component.sendOtp(emailChannel);

      expect(lastError()).toBe(BACKEND_TEXT);
    });

    it('other 400s of send-otp keep the backend text', () => {
      service['sendVerifyOtp'].mockReturnValue(throwError(() => apiError('0x0006000E', 400)));

      component.sendOtp(emailChannel);

      expect(lastError()).toBe(BACKEND_TEXT);
    });
  });

  describe('the abuse caps still read through the VEZHA-237 messages', () => {
    it.each([
      ['0x00060019', 'address'],
      ['0x0006001C', 'daily'],
    ] as const)('send-otp 429 %s: its own message, no lock, the button stays', (code, key) => {
      failVerify(USED_UP);
      service['sendVerifyOtp'].mockReturnValue(throwError(() => apiError(code, 429)));

      resendButtons()[0].click();
      fixture.detectChanges();

      expect(lastError()).toBe(en.notifications.limit[key]);
      expect(component.isLocked('ch-email')).toBe(false);
      expect(resendButtons().length).toBe(1);
    });
  });

  describe('i18n', () => {
    it('en and uk define the new keys, and uk differs from en', () => {
      expect(uk.notifications.sendNewCode).not.toBe(en.notifications.sendNewCode);
      for (const key of ['attempts', 'attemptsNote', 'resendWait'] as const) {
        expect(en.notifications.limit[key].length).toBeGreaterThan(5);
        expect(uk.notifications.limit[key].length).toBeGreaterThan(5);
        expect(uk.notifications.limit[key]).not.toBe(en.notifications.limit[key]);
      }
    });

    it('the button label is the uk text when the language is uk', () => {
      TestBed.inject(TranslateService).use('uk');
      failVerify(USED_UP);

      expect(resendButtons()[0].textContent).toContain(uk.notifications.sendNewCode);
    });
  });
});
