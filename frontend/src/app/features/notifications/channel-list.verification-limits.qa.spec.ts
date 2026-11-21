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
import { VERIFICATION_LOCK_MS } from './verification-limits';
import en from '../../../../public/assets/i18n/en.json';
import uk from '../../../../public/assets/i18n/uk.json';

/**
 * VEZHA-237 QA: hostile code values, Retry-After header edge cases through the component, and
 * the life of the lock note (refresh, delete and re-add, another channel, a page left open).
 */
describe('ChannelListComponent verification limits, QA (VEZHA-237)', () => {
  const LOCKED = '0x0006001B';
  const DAILY = '0x0006001C';
  const BACKEND_TEXT = 'backend english text';

  const ch = (id: string): NotificationChannel => ({
    id,
    userId: 'user-1',
    type: 'Email',
    configJson: '{"email":"a@example.com"}',
    displayName: null,
    verified: false,
  });

  let fixture: ComponentFixture<ChannelListComponent>;
  let component: ChannelListComponent;
  let service: Record<string, ReturnType<typeof vi.fn>>;
  let message: { success: ReturnType<typeof vi.fn>; error: ReturnType<typeof vi.fn> };

  function httpError(body: unknown, status = 429, headers?: HttpHeaders) {
    return new HttpErrorResponse({
      error: body,
      status,
      statusText: 'x',
      headers: headers ?? new HttpHeaders(),
    });
  }
  const limitError = (code: string, headers?: Record<string, string | string[]>) =>
    httpError({ error: BACKEND_TEXT, code }, 429, new HttpHeaders(headers));

  const lastError = () => message.error.mock.calls.at(-1)?.[0] as string;

  beforeEach(async () => {
    service = {
      getChannels: vi.fn().mockReturnValue(of([ch('a'), ch('b')])),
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

  function lock(id: string): void {
    service['sendVerifyOtp'].mockReturnValue(throwError(() => limitError(LOCKED)));
    component.sendOtp(ch(id));
  }

  describe('hostile code values take the generic path', () => {
    const hostile: [string, unknown][] = [
      ['object', { code: { v: LOCKED } }],
      ['array', { code: [LOCKED] }],
      ['number', { code: 0x0006001b }],
      ['null', { code: null }],
      ['oversized', { code: LOCKED + ' '.repeat(5000) }],
      ['markup', { code: '<img src=x onerror=alert(1)>' }],
      ['__proto__', { code: '__proto__' }],
      ['constructor', { code: 'constructor' }],
      ['body is a string', LOCKED],
      ['body is null', null],
    ];

    for (const [name, body] of hostile) {
      it(`${name}: backend text kept, nothing locked`, () => {
        const text = body !== null && typeof body === 'object' ? { error: BACKEND_TEXT, ...body } : body;
        service['sendVerifyOtp'].mockReturnValue(throwError(() => httpError(text)));
        component.sendOtp(ch('a'));

        expect(message.error).toHaveBeenCalledTimes(1);
        expect(component.isLocked('a')).toBe(false);
        expect(lastError()).toBe(typeof text === 'object' && text !== null ? BACKEND_TEXT : 'Failed to send code');
      });
    }

    it('a markup error text on a mapped code is not shown at all (the translation is)', () => {
      service['sendVerifyOtp'].mockReturnValue(
        throwError(() =>
          httpError({ error: '<img src=x onerror=alert(1)>', code: DAILY }),
        ),
      );
      component.sendOtp(ch('a'));
      expect(lastError()).toBe(en.notifications.limit.daily);
      expect(lastError()).not.toContain('<');
    });
  });

  describe('Retry-After through the component', () => {
    beforeEach(() => {
      vi.useFakeTimers();
      vi.setSystemTime(new Date('2026-11-21T10:00:00Z'));
    });

    function sendWith(headers: Record<string, string | string[]>): string {
      service['sendVerifyOtp'].mockReturnValue(throwError(() => limitError(DAILY, headers)));
      component.sendOtp(ch('a'));
      return lastError();
    }

    it('the header name is matched case-insensitively', () => {
      for (const name of ['retry-after', 'RETRY-AFTER', 'Retry-After']) {
        expect(sendWith({ [name]: '60' }), name).toContain('Try again after');
      }
    });

    it('a repeated header: the first value is used, one time only', () => {
      const text = sendWith({ 'Retry-After': ['60', '7200'] });
      expect(text.match(/Try again after/g)?.length).toBe(1);
    });

    it('unusable values add no time and never print "Invalid Date"', () => {
      for (const bad of [
        '0',
        '-1',
        '',
        '  ',
        'soon',
        '9007199254740991',
        'Sat, 13 Sep 275760 00:00:00 GMT',
        'Wed, 21 Oct 2099 07:28:00 GMT',
        'Thu, 01 Jan 1970 00:00:00 GMT',
        '120, 60',
      ]) {
        const text = sendWith({ 'Retry-After': bad });
        expect(text, bad).toBe(en.notifications.limit.daily);
      }
    });

    it('no header at all adds no time', () => {
      service['sendVerifyOtp'].mockReturnValue(throwError(() => limitError(DAILY)));
      component.sendOtp(ch('a'));
      expect(lastError()).toBe(en.notifications.limit.daily);
    });

    it('a failing request gives exactly one toast and no success toast', () => {
      sendWith({ 'Retry-After': '60' });
      expect(message.error).toHaveBeenCalledTimes(1);
      expect(message.success).not.toHaveBeenCalled();
    });
  });

  describe('lock lifecycle', () => {
    it('a refresh of the channel list keeps the lock note', () => {
      lock('a');
      service['createChannel'].mockReturnValue(of(ch('c')));
      component.showCreateForm.set(true);
      component.newChannelType = 'Email';
      component.newChannelEmail = 'new@example.com';
      component.onCreate();
      expect(service['getChannels']).toHaveBeenCalledTimes(2);
      expect(component.isLocked('a')).toBe(true);
    });

    it('delete and add again: the new channel (new id) is not locked', () => {
      lock('a');
      service['getChannels'].mockReturnValue(of([ch('b'), ch('a2')]));
      service['createChannel'].mockReturnValue(of(ch('a2')));
      component.showCreateForm.set(true);
      component.newChannelType = 'Email';
      component.newChannelEmail = 'a@example.com';
      component.onCreate();
      fixture.detectChanges();

      expect(component.isLocked('a2')).toBe(false);
      const el = fixture.nativeElement as HTMLElement;
      expect(el.querySelectorAll('.verify-locked').length).toBe(0);
      expect(el.querySelectorAll('.verify-section button').length).toBe(2);
    });

    it('a successful verify of another channel does not touch the lock', () => {
      lock('a');
      component.verifyingChannelId = 'b';
      component.otpCode = '123456';
      service['verifyChannelOtp'].mockReturnValue(of({ message: 'ok' }));
      component.verifyOtp('b');
      expect(component.isLocked('a')).toBe(true);
      expect(component.isLocked('b')).toBe(false);
    });

    it('a successful send for another channel does not touch the lock', () => {
      lock('a');
      service['sendVerifyOtp'].mockReturnValue(of({ message: 'sent' }));
      component.sendOtp(ch('b'));
      expect(component.isLocked('a')).toBe(true);
      expect(component.verifyingChannelId).toBe('b');
    });

    it('a lock on one channel does not wipe the code typed for another', () => {
      component.verifyingChannelId = 'b';
      component.otpCode = '123456';
      lock('a');
      expect(component.verifyingChannelId).toBe('b');
      expect(component.otpCode).toBe('123456');
    });

    it('a locked verify wipes the code of its own channel', () => {
      component.verifyingChannelId = 'a';
      component.otpCode = '123456';
      service['verifyChannelOtp'].mockReturnValue(throwError(() => limitError(LOCKED)));
      component.verifyOtp('a');
      expect(component.verifyingChannelId).toBe('');
      expect(component.otpCode).toBe('');
    });

    it('locking twice is harmless: still one note, still locked', () => {
      lock('a');
      lock('a');
      fixture.detectChanges();
      expect(component.isLocked('a')).toBe(true);
      expect((fixture.nativeElement as HTMLElement).querySelectorAll('.verify-locked').length).toBe(1);
    });

    describe('a page left open', () => {
      beforeEach(() => {
        vi.useFakeTimers();
        vi.setSystemTime(new Date('2026-11-21T10:00:00Z'));
      });

      it('the lock holds just before 24 h and ends at 24 h', () => {
        lock('a');
        vi.setSystemTime(Date.now() + VERIFICATION_LOCK_MS - 1000);
        expect(component.isLocked('a')).toBe(true);
        vi.setSystemTime(Date.now() + 1000);
        expect(component.isLocked('a')).toBe(false);
      });

      it('after the lock ended the send button is back, and a new 0x0006001B locks again', () => {
        lock('a');
        vi.setSystemTime(Date.now() + VERIFICATION_LOCK_MS + 1000);
        fixture.changeDetectorRef.markForCheck();
        fixture.detectChanges();
        const el = fixture.nativeElement as HTMLElement;
        expect(el.querySelectorAll('.verify-locked').length).toBe(0);
        expect(el.querySelectorAll('.verify-section button').length).toBe(2);

        lock('a');
        expect(component.isLocked('a')).toBe(true);
      });
    });
  });

  describe('locked note', () => {
    it('is one status paragraph with the translated text; uk differs from en', () => {
      lock('a');
      fixture.detectChanges();
      const el = fixture.nativeElement as HTMLElement;
      const note = el.querySelector('.verify-locked');
      expect(note?.getAttribute('role')).toBe('status');
      expect(note?.textContent?.trim()).toBe(en.notifications.limit.lockedNote);

      TestBed.inject(TranslateService).use('uk');
      fixture.detectChanges();
      expect(el.querySelector('.verify-locked')?.textContent?.trim()).toBe(
        uk.notifications.limit.lockedNote,
      );
      expect(uk.notifications.limit.lockedNote).not.toBe(en.notifications.limit.lockedNote);
    });
  });
});
