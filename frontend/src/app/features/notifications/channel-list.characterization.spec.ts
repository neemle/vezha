import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { NzMessageService } from 'ng-zorro-antd/message';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { ChannelListComponent } from './channel-list.component';
import { NotificationService } from '../../core/api/notification.service';
import { routes } from '../../app.routes';
import en from '../../../../public/assets/i18n/en.json';

/**
 * VEZHA-208 S7c: CHARACTERIZATION of the legacy per-user channel UI (Email and Telegram, route
 * `notifications`, `/api/notifications/*`). Written against the tree BEFORE the cluster channel UI
 * existed and green there; it must stay green and unchanged: the new cluster feature is a separate
 * page, service and route and touches none of this.
 *
 * It is a hand-written literal copy of what the legacy page asks of the server and shows to a
 * person (paths, methods, bodies, texts), not derived from the code under test. The deeper
 * behaviour (the verification limits, the resend rules) has its own specs next to the component.
 */
describe('legacy per-user notification channels (characterization)', () => {
  let http: HttpTestingController;
  let message: { success: ReturnType<typeof vi.fn>; error: ReturnType<typeof vi.fn> };

  const emailChannel = {
    id: 'ch-1',
    userId: 'user-1',
    type: 'Email',
    configJson: '{"email":"user@example.com"}',
    displayName: 'Work email',
    verified: true,
  };
  const telegramChannel = {
    id: 'ch-2',
    userId: 'user-1',
    type: 'Telegram',
    configJson: null,
    displayName: null,
    verified: false,
  };

  async function setup(): Promise<{ fixture: ComponentFixture<ChannelListComponent>; el: HTMLElement }> {
    message = { success: vi.fn(), error: vi.fn() };
    await TestBed.configureTestingModule({
      imports: [ChannelListComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        { provide: NzMessageService, useValue: message },
      ],
    }).compileComponents();
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', en);
    translate.use('en');
    http = TestBed.inject(HttpTestingController);
    const fixture = TestBed.createComponent(ChannelListComponent);
    fixture.detectChanges();
    return { fixture, el: fixture.nativeElement as HTMLElement };
  }

  afterEach(() => {
    http.verify();
  });

  describe('the service: every call the legacy page can make', () => {
    let service: NotificationService;

    beforeEach(async () => {
      await TestBed.configureTestingModule({
        providers: [provideHttpClient(), provideHttpClientTesting()],
      }).compileComponents();
      http = TestBed.inject(HttpTestingController);
      service = TestBed.inject(NotificationService);
    });

    it('lists the channels of the signed-in user', () => {
      service.getChannels().subscribe();
      const req = http.expectOne('/api/notifications/channels');
      expect(req.request.method).toBe('GET');
      req.flush([]);
    });

    it('creates a channel with the dto as the body', () => {
      service.createChannel({ type: 'Email', email: 'a@example.com', displayName: 'Work' }).subscribe();
      const req = http.expectOne('/api/notifications/channels');
      expect(req.request.method).toBe('POST');
      expect(req.request.body).toEqual({ type: 'Email', email: 'a@example.com', displayName: 'Work' });
      req.flush(emailChannel);
    });

    it('renames, deletes, links Telegram, sends and verifies the code', () => {
      service.updateDisplayName('c1', 'New').subscribe();
      let req = http.expectOne('/api/notifications/channels/c1/display-name');
      expect(req.request.method).toBe('PUT');
      expect(req.request.body).toEqual({ displayName: 'New' });
      req.flush(emailChannel);

      service.deleteChannel('c1').subscribe();
      req = http.expectOne('/api/notifications/channels/c1');
      expect(req.request.method).toBe('DELETE');
      req.flush(null);

      service.generateTelegramLink().subscribe();
      req = http.expectOne('/api/notifications/telegram/link');
      expect(req.request.method).toBe('POST');
      expect(req.request.body).toEqual({});
      req.flush({ token: 't', expiresAt: '2030-01-01T00:00:00Z' });

      service.sendVerifyOtp('c1').subscribe();
      req = http.expectOne('/api/notifications/channels/c1/send-otp');
      expect(req.request.method).toBe('POST');
      expect(req.request.body).toEqual({});
      req.flush({ message: 'sent' });

      service.verifyChannelOtp('c1', '123456').subscribe();
      req = http.expectOne('/api/notifications/channels/c1/verify-otp');
      expect(req.request.method).toBe('POST');
      expect(req.request.body).toEqual({ otp: '123456' });
      req.flush(emailChannel);
    });
  });

  describe('the page', () => {
    it('asks for the user channels once and shows them as cards (type, alias, config text, verified state)', async () => {
      const { fixture, el } = await setup();
      http.expectOne('/api/notifications/channels').flush([emailChannel, telegramChannel]);
      fixture.detectChanges();
      await fixture.whenStable();
      fixture.detectChanges();

      expect(el.querySelector('h1')?.textContent?.trim()).toBe('Notification Channels');
      const cards = Array.from(el.querySelectorAll('nz-card.channel-card'));
      expect(cards.length).toBe(2);
      // the alias is the heading, the type is the sub line; without an alias the type is the heading
      expect(cards[0].querySelector('.channel-type')?.textContent?.trim()).toBe('Work email');
      expect(cards[0].querySelector('.channel-subtype')?.textContent?.trim()).toBe('Email');
      expect(cards[0].querySelector('.config-text')?.textContent?.trim()).toBe('{"email":"user@example.com"}');
      expect(cards[0].textContent).toContain('Verified');
      expect(cards[1].querySelector('.channel-type')?.textContent?.trim()).toBe('Telegram');
      expect(cards[1].querySelector('.channel-subtype')).toBeNull();
      expect(cards[1].textContent).toContain('Unverified');
    });

    it('offers exactly two header actions and one type select, and no cluster-channel request is made', async () => {
      const { fixture, el } = await setup();
      http.expectOne('/api/notifications/channels').flush([]);
      fixture.detectChanges();
      const buttons = Array.from(el.querySelectorAll('.header-actions button')).map((b) => b.textContent?.trim());
      expect(buttons).toEqual(['Add Channel', 'Link Telegram']);
      expect(el.textContent).toContain('No notification channels');
      expect(el.textContent).toContain('Add email or Telegram channels to receive alert notifications.');

      // opening the form shows the one type select ("Select type"), whose options are Email and Telegram
      (el.querySelector('.header-actions button') as HTMLButtonElement).click();
      fixture.detectChanges();
      expect(el.querySelector('nz-card.create-form-card')).not.toBeNull();
      expect(el.querySelectorAll('nz-select').length).toBe(1);
      expect(el.querySelector('nz-select')?.textContent).toContain('Select type');
      expect(el.querySelector('.create-form-card')?.textContent).toContain('Channel Type');
      // the only HTTP made is the one list above: no /api/clusters/.../notification-channels call
      http.expectNone((r) => r.url.includes('/api/clusters/'));
    });

    it('creates an Email channel with { type, email, displayName } and reloads the list', async () => {
      const { fixture } = await setup();
      http.expectOne('/api/notifications/channels').flush([]);
      const component = fixture.componentInstance;
      component.newChannelType = 'Email';
      component.newChannelEmail = 'user@example.com';
      component.newChannelAlias = 'Work';
      component.onCreate();
      const create = http.expectOne('/api/notifications/channels');
      expect(create.request.method).toBe('POST');
      expect(create.request.body).toEqual({ type: 'Email', email: 'user@example.com', displayName: 'Work' });
      create.flush(emailChannel);
      expect(message.success).toHaveBeenCalledWith('Channel created');
      http.expectOne('/api/notifications/channels').flush([emailChannel]);
    });
  });

  describe('the routes', () => {
    it('keeps the per-user page at /notifications behind the auth guard, with its own breadcrumb', () => {
      const route = routes.find((r) => r.path === 'notifications');
      expect(route).toBeDefined();
      expect(route?.canActivate?.length).toBe(1);
      expect(route?.data?.['breadcrumb']).toBe('Notifications');
      expect(route?.data?.['parents']).toBeUndefined();
    });

    it('lazy-loads the legacy ChannelListComponent for it', async () => {
      const route = routes.find((r) => r.path === 'notifications');
      const loaded = await (route?.loadComponent as () => Promise<unknown>)();
      expect(loaded).toBe(ChannelListComponent);
    });
  });
});
