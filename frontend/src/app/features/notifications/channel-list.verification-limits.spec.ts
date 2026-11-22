import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { HttpErrorResponse, HttpHeaders, provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { of, throwError } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { ChannelListComponent } from './channel-list.component';
import { NotificationService } from '../../core/api/notification.service';
import { NotificationChannel } from '../../core/models/notification.model';
import { LocalDatetimePipe } from '../../shared/pipes';
import { VERIFICATION_LIMITS } from './verification-limits';
import en from '../../../../public/assets/i18n/en.json';
import uk from '../../../../public/assets/i18n/uk.json';

/**
 * VEZHA-237: the four verification 429 codes the backend sends (VEZHA-201) get their own
 * message, a retry time only when the response carries a Retry-After header, and a locked
 * verify closes the code box. Everything else keeps the generic path.
 */
describe('ChannelListComponent verification 429 codes (VEZHA-237)', () => {
  const ADDRESS = '0x00060019';
  const UNVERIFIED = '0x0006001A';
  const LOCKED = '0x0006001B';
  const DAILY = '0x0006001C';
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

  function limitError(code: string | null, status = 429, headers?: Record<string, string>) {
    return new HttpErrorResponse({
      error: code === null ? { error: BACKEND_TEXT } : { error: BACKEND_TEXT, code },
      status,
      statusText: status === 429 ? 'Too Many Requests' : 'Error',
      headers: new HttpHeaders(headers),
    });
  }

  const enText = (key: 'address' | 'unverified' | 'locked' | 'daily') => en.notifications.limit[key];

  function lastError(): string {
    return message.error.mock.calls.at(-1)?.[0] as string;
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

  afterEach(() => {
    vi.useRealTimers();
  });

  describe('message per code', () => {
    it('0x00060019 (address cap) on send-otp: its own message, no code box, not locked', () => {
      service['sendVerifyOtp'].mockReturnValue(throwError(() => limitError(ADDRESS)));
      component.sendOtp(emailChannel);

      expect(lastError()).toBe(enText('address'));
      expect(component.verifyingChannelId).toBe('');
      expect(component.isLocked('ch-email')).toBe(false);
      expect(component.sendingOtp()).toBe(false);
    });

    it('0x0006001C (daily cap) on send-otp: its own message, no code box, not locked', () => {
      service['sendVerifyOtp'].mockReturnValue(throwError(() => limitError(DAILY)));
      component.sendOtp(emailChannel);

      expect(lastError()).toBe(enText('daily'));
      expect(component.verifyingChannelId).toBe('');
      expect(component.isLocked('ch-email')).toBe(false);
    });

    it('0x0006001A (unverified-channel cap) on create: its own message, the form stays open', () => {
      service['createChannel'].mockReturnValue(throwError(() => limitError(UNVERIFIED)));
      component.showCreateForm.set(true);
      component.newChannelType = 'Email';
      component.newChannelEmail = 'new@example.com';
      component.onCreate();

      expect(lastError()).toBe(enText('unverified'));
      expect(component.creating()).toBe(false);
      expect(component.showCreateForm()).toBe(true);
      expect(component.newChannelEmail).toBe('new@example.com');
    });

    it('the four codes give four different messages, none of them the backend text', () => {
      const texts = [ADDRESS, UNVERIFIED, LOCKED, DAILY].map((code) => {
        service['sendVerifyOtp'].mockReturnValue(throwError(() => limitError(code)));
        component.sendOtp(otherEmailChannel);
        return lastError();
      });
      expect(new Set(texts).size).toBe(4);
      expect(texts).not.toContain(BACKEND_TEXT);
    });

    it('a lower-case code spelling is read the same', () => {
      service['sendVerifyOtp'].mockReturnValue(
        throwError(() => limitError('0x0006001c')),
      );
      component.sendOtp(emailChannel);
      expect(lastError()).toBe(enText('daily'));
    });
  });

  describe('locked verify (0x0006001B)', () => {
    it('verify-otp: closes the code box, clears the code, says the channel is locked', () => {
      component.verifyingChannelId = 'ch-email';
      component.otpCode = '123456';
      service['verifyChannelOtp'].mockReturnValue(throwError(() => limitError(LOCKED)));

      component.verifyOtp('ch-email');

      expect(lastError()).toBe(enText('locked'));
      expect(lastError()).not.toMatch(/try again later/i);
      expect(component.verifyingChannelId).toBe('');
      expect(component.otpCode).toBe('');
      expect(component.isLocked('ch-email')).toBe(true);
      expect(component.verifyingOtp()).toBe(false);
    });

    it('renders the code box while a code is being entered (control for the next test)', () => {
      component.verifyingChannelId = 'ch-email';
      fixture.changeDetectorRef.markForCheck();
      fixture.detectChanges();
      const el = fixture.nativeElement as HTMLElement;
      expect(el.querySelectorAll('.otp-input').length).toBe(1);
      expect(el.querySelectorAll('.verify-locked').length).toBe(0);
    });

    it('renders the locked note instead of the code box and the send button', () => {
      component.verifyingChannelId = 'ch-email';
      service['verifyChannelOtp'].mockReturnValue(throwError(() => limitError(LOCKED)));
      component.otpCode = '000000';
      component.verifyOtp('ch-email');
      fixture.detectChanges();
      const el = fixture.nativeElement as HTMLElement;

      // ch-email: locked note, no code input; ch-email-2 (not locked) still offers the send button
      expect(el.querySelectorAll('.otp-input').length).toBe(0);
      expect(el.querySelectorAll('.verify-locked').length).toBe(1);
      expect(el.querySelector('.verify-locked')?.textContent).toContain(
        en.notifications.limit.lockedNote,
      );
      expect(el.querySelectorAll('.verify-section button').length).toBe(1);
    });

    it('the real flow: send a code, the box opens, the locked verify closes it', async () => {
      const el = fixture.nativeElement as HTMLElement;
      service['sendVerifyOtp'].mockReturnValue(of({ message: 'sent' }));
      component.sendOtp(emailChannel);
      await fixture.whenStable();
      expect(el.querySelectorAll('.otp-input').length).toBe(1);

      component.otpCode = '111111';
      service['verifyChannelOtp'].mockReturnValue(throwError(() => limitError(LOCKED)));
      component.verifyOtp('ch-email');
      await fixture.whenStable();

      expect(el.querySelectorAll('.otp-input').length).toBe(0);
      expect(el.querySelectorAll('.verify-locked').length).toBe(1);
    });

    it('only the locked channel is locked', () => {
      component.verifyingChannelId = 'ch-email';
      component.otpCode = '1';
      service['verifyChannelOtp'].mockReturnValue(throwError(() => limitError(LOCKED)));
      component.verifyOtp('ch-email');

      expect(component.isLocked('ch-email')).toBe(true);
      expect(component.isLocked('ch-email-2')).toBe(false);
    });

    it('locking another channel leaves an open code box on this one open', () => {
      component.verifyingChannelId = 'ch-email-2';
      component.otpCode = '1';
      service['verifyChannelOtp'].mockReturnValue(throwError(() => limitError(LOCKED)));
      component.verifyOtp('ch-email');

      expect(component.verifyingChannelId).toBe('ch-email-2');
    });

    it('send-otp on a locked channel: locked message, channel marked locked', () => {
      service['sendVerifyOtp'].mockReturnValue(throwError(() => limitError(LOCKED)));
      component.sendOtp(emailChannel);

      expect(lastError()).toBe(enText('locked'));
      expect(component.isLocked('ch-email')).toBe(true);
      expect(component.verifyingChannelId).toBe('');
    });

    it('a non-lock limit on verify-otp keeps the code box open', () => {
      component.verifyingChannelId = 'ch-email';
      component.otpCode = '123456';
      service['verifyChannelOtp'].mockReturnValue(throwError(() => limitError(DAILY)));
      component.verifyOtp('ch-email');

      expect(lastError()).toBe(enText('daily'));
      expect(component.verifyingChannelId).toBe('ch-email');
      expect(component.isLocked('ch-email')).toBe(false);
    });
  });

  describe('retry time', () => {
    const NOW = new Date('2026-11-21T10:00:00Z');
    const expectedTime = (seconds: number) =>
      new LocalDatetimePipe().transform(new Date(NOW.getTime() + seconds * 1000), 'human');

    beforeEach(() => {
      vi.useFakeTimers();
      vi.setSystemTime(NOW);
    });

    it('shown when Retry-After carries seconds', () => {
      service['sendVerifyOtp'].mockReturnValue(
        throwError(() => limitError(ADDRESS, 429, { 'Retry-After': '1800' })),
      );
      component.sendOtp(emailChannel);

      expect(lastError()).toBe(
        `${enText('address')} Try again after ${expectedTime(1800)}.`,
      );
    });

    // VEZHA-234: the backend sends the header on these two codes, whole seconds until the OLDEST
    // counted send leaves the window that tripped (at least 1, at most 86400), on send-otp.
    it.each([
      [ADDRESS, 'address', '600', 600],
      [ADDRESS, 'address', '3300', 3300],
      [ADDRESS, 'address', '6400', 6400],
      [DAILY, 'daily', '1', 1],
      [DAILY, 'daily', '36400', 36400],
      [DAILY, 'daily', '86400', 86400],
    ] as const)(
      'VEZHA-234: %s (%s) with the backend wait of %s s shows the time it ends',
      (code, key, header, seconds) => {
        service['sendVerifyOtp'].mockReturnValue(
          throwError(() => limitError(code, 429, { 'Retry-After': header })),
        );
        component.sendOtp(emailChannel);

        expect(lastError()).toBe(`${enText(key)} Try again after ${expectedTime(seconds)}.`);
        expect(component.verifyingChannelId).toBe('');
        expect(component.isLocked('ch-email')).toBe(false);
      },
    );

    it('VEZHA-234: the wait is read from the header of THIS answer, per code and per answer', () => {
      service['sendVerifyOtp']
        .mockReturnValueOnce(throwError(() => limitError(ADDRESS, 429, { 'Retry-After': '120' })))
        .mockReturnValueOnce(throwError(() => limitError(DAILY, 429, { 'Retry-After': '7200' })))
        .mockReturnValueOnce(throwError(() => limitError(ADDRESS, 429)));
      component.sendOtp(emailChannel);
      expect(lastError()).toBe(`${enText('address')} Try again after ${expectedTime(120)}.`);
      component.sendOtp(emailChannel);
      expect(lastError()).toBe(`${enText('daily')} Try again after ${expectedTime(7200)}.`);
      // an answer without the header (an older backend) promises nothing
      component.sendOtp(emailChannel);
      expect(lastError()).toBe(enText('address'));
    });

    it('shown when Retry-After carries an HTTP date', () => {
      const at = new Date(NOW.getTime() + 3600 * 1000).toUTCString();
      service['sendVerifyOtp'].mockReturnValue(
        throwError(() => limitError(DAILY, 429, { 'Retry-After': at })),
      );
      component.sendOtp(emailChannel);

      expect(lastError()).toBe(`${enText('daily')} Try again after ${expectedTime(3600)}.`);
    });

    it('shown for the lock too, and the box is still closed', () => {
      component.verifyingChannelId = 'ch-email';
      component.otpCode = '123456';
      service['verifyChannelOtp'].mockReturnValue(
        throwError(() => limitError(LOCKED, 429, { 'Retry-After': '86400' })),
      );
      component.verifyOtp('ch-email');

      expect(lastError()).toBe(`${enText('locked')} Try again after ${expectedTime(86400)}.`);
      expect(component.verifyingChannelId).toBe('');
      expect(component.isLocked('ch-email')).toBe(true);
    });

    it('shown for create as well', () => {
      service['createChannel'].mockReturnValue(
        throwError(() => limitError(UNVERIFIED, 429, { 'Retry-After': '60' })),
      );
      component.newChannelType = 'Email';
      component.newChannelEmail = 'x@example.com';
      component.onCreate();

      expect(lastError()).toBe(`${enText('unverified')} Try again after ${expectedTime(60)}.`);
    });

    it.each([
      ['no header', undefined],
      ['an empty header', { 'Retry-After': '' }],
      ['an unreadable header', { 'Retry-After': 'soon' }],
      ['zero seconds', { 'Retry-After': '0' }],
      ['a date in the past', { 'Retry-After': new Date(NOW.getTime() - 5000).toUTCString() }],
    ])('absent with %s: no retry time is promised', (_name, headers) => {
      service['sendVerifyOtp'].mockReturnValue(
        throwError(() => limitError(ADDRESS, 429, headers)),
      );
      component.sendOtp(emailChannel);

      expect(lastError()).toBe(enText('address'));
      expect(lastError()).not.toContain('Try again after');
    });

    it('a body field is not read as a retry time (the backend sends it in the header only)', () => {
      const err = new HttpErrorResponse({
        error: { error: BACKEND_TEXT, code: ADDRESS, retry_after: 30, retryAfter: 30 },
        status: 429,
      });
      service['sendVerifyOtp'].mockReturnValue(throwError(() => err));
      component.sendOtp(emailChannel);

      expect(lastError()).toBe(enText('address'));
    });
  });

  describe('generic path unchanged', () => {
    // 0x00060018 was the code used here until VEZHA-202 gave it its own handling (see
    // channel-list.resend.spec.ts); 0x00060099 is a code no route returns.
    it('429 with another code keeps the backend text (send, verify, create)', () => {
      service['sendVerifyOtp'].mockReturnValue(throwError(() => limitError('0x00060099')));
      component.sendOtp(emailChannel);
      expect(lastError()).toBe(BACKEND_TEXT);

      component.verifyingChannelId = 'ch-email';
      component.otpCode = '1';
      service['verifyChannelOtp'].mockReturnValue(throwError(() => limitError('0x00060099')));
      component.verifyOtp('ch-email');
      expect(lastError()).toBe(BACKEND_TEXT);
      expect(component.verifyingChannelId).toBe('ch-email');
      expect(component.isLocked('ch-email')).toBe(false);

      service['createChannel'].mockReturnValue(throwError(() => limitError('0x00060099')));
      component.newChannelType = 'Email';
      component.newChannelEmail = 'x@example.com';
      component.onCreate();
      expect(lastError()).toBe(BACKEND_TEXT);
    });

    it('429 without a code keeps the backend text', () => {
      service['sendVerifyOtp'].mockReturnValue(throwError(() => limitError(null)));
      component.sendOtp(emailChannel);
      expect(lastError()).toBe(BACKEND_TEXT);
    });

    it('429 with an inherited property name as the code is not a mapped code', () => {
      service['sendVerifyOtp'].mockReturnValue(throwError(() => limitError('constructor')));
      component.sendOtp(emailChannel);
      expect(lastError()).toBe(BACKEND_TEXT);
    });

    it.each([400, 401, 403, 404, 500, 503])(
      'a %i that carries a limit code is not rendered as one and does not lock',
      (status) => {
        component.verifyingChannelId = 'ch-email';
        component.otpCode = '1';
        service['verifyChannelOtp'].mockReturnValue(
          throwError(() => limitError(LOCKED, status, { 'Retry-After': '60' })),
        );
        component.verifyOtp('ch-email');

        expect(lastError()).toBe(BACKEND_TEXT);
        expect(component.verifyingChannelId).toBe('ch-email');
        expect(component.isLocked('ch-email')).toBe(false);
      },
    );

    it('a non-HTTP error shows nothing, as before', () => {
      service['sendVerifyOtp'].mockReturnValue(throwError(() => new Error('boom')));
      component.sendOtp(emailChannel);
      expect(message.error).not.toHaveBeenCalled();
    });

    it('a successful send still opens the code box', () => {
      service['sendVerifyOtp'].mockReturnValue(of({ message: 'sent' }));
      component.sendOtp(emailChannel);
      expect(component.verifyingChannelId).toBe('ch-email');
      expect(message.success).toHaveBeenCalledWith('Verification code sent');
    });
  });

  describe('i18n', () => {
    const keys = ['address', 'unverified', 'locked', 'lockedNote', 'daily', 'retryAfter'] as const;

    it('every mapped code points at an existing message key in en and uk', () => {
      const codes = Object.keys(VERIFICATION_LIMITS).sort();
      expect(codes).toEqual([ADDRESS, UNVERIFIED, LOCKED, DAILY].sort());
      for (const code of codes) {
        const key = VERIFICATION_LIMITS[code].messageKey.replace('notifications.limit.', '');
        expect(Object.keys(en.notifications.limit)).toContain(key);
        expect(Object.keys(uk.notifications.limit)).toContain(key);
      }
    });

    it('en and uk define the same limit keys, uk differs from en, retryAfter has {{time}}', () => {
      expect(Object.keys(uk.notifications.limit).sort()).toEqual(
        Object.keys(en.notifications.limit).sort(),
      );
      for (const k of keys) {
        expect(uk.notifications.limit[k]).not.toBe(en.notifications.limit[k]);
        expect(uk.notifications.limit[k].length).toBeGreaterThan(5);
      }
      expect(en.notifications.limit.retryAfter).toContain('{{time}}');
      expect(uk.notifications.limit.retryAfter).toContain('{{time}}');
    });

    it('the locked verify message in uk is shown when the language is uk', () => {
      TestBed.inject(TranslateService).use('uk');
      service['verifyChannelOtp'].mockReturnValue(throwError(() => limitError(LOCKED)));
      component.verifyingChannelId = 'ch-email';
      component.otpCode = '1';
      component.verifyOtp('ch-email');
      expect(lastError()).toBe(uk.notifications.limit.locked);
    });

    it('a language without the keys falls back to en', () => {
      const translate = TestBed.inject(TranslateService);
      translate.setFallbackLang('en');
      translate.setTranslation('fr', { notifications: { title: 'Canaux' } });
      translate.use('fr');
      service['sendVerifyOtp'].mockReturnValue(throwError(() => limitError(DAILY)));
      component.sendOtp(emailChannel);
      expect(lastError()).toBe(enText('daily'));
    });
  });
});
