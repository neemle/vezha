import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { AdminCustomersComponent } from './admin-customers.component';
import { PlatformAdminService } from '../../core/api/platform-admin.service';
import { CustomerRow } from '../../core/models/platform-admin.model';

// VEZHA-169: nz-modal renders a string `nzContent` as HTML. The e-mail address of a customer is
// text the customer chose (and the confirmation texts wrap it in <b>), so the modals that name
// it must escape it, whether the text is a template literal or a translation with `{{email}}`.
describe('AdminCustomersComponent confirmations name the customer as text', () => {
  const HOSTILE = '<img src=x onerror=alert(1)>"&\'@evil.test';
  const ESCAPED = '&lt;img src=x onerror=alert(1)&gt;&quot;&amp;&#39;@evil.test';

  let component: AdminCustomersComponent;
  let modalSpy: { confirm: ReturnType<typeof vi.fn> };

  const row = (overrides: Partial<CustomerRow> = {}): CustomerRow => ({
    id: 'u1',
    email: HOSTILE,
    name: 'Mallory',
    isPlatformAdmin: false,
    createdAt: '2024-01-01T00:00:00Z',
    clusterCount: 0,
    serverCount: 0,
    licenseCount: 0,
    activeSshSessions: 0,
    activeVncSessions: 0,
    blockedAt: null,
    deletedAt: null,
    ...overrides,
  });

  const contentOfOnlyCall = (): string => {
    expect(modalSpy.confirm).toHaveBeenCalledTimes(1);
    return modalSpy.confirm.mock.calls[0][0].nzContent as string;
  };

  beforeEach(async () => {
    modalSpy = { confirm: vi.fn() };
    await TestBed.configureTestingModule({
      imports: [AdminCustomersComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: PlatformAdminService, useValue: {} },
      ],
    }).compileComponents();

    // the English texts of the three confirmations, as the shipped translation has them
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', {
      admin: {
        blockConfirm: 'Block <b>{{email}}</b>? They will be unable to sign in until unblocked.',
        unblockConfirm: 'Unblock <b>{{email}}</b> and restore access?',
        deleteConfirm: 'Delete <b>{{email}}</b>? This removes the user.',
      },
    });
    translate.use('en');

    component = TestBed.createComponent(AdminCustomersComponent).componentInstance;
    // the component imports NzModalModule, which brings its own service: spy on the one it injected
    (component as unknown as { modal: { confirm: unknown } }).modal.confirm = modalSpy.confirm;
  });

  it('the role change shows the e-mail as text', () => {
    component.toggleRole(row());

    const html = contentOfOnlyCall();
    expect(html).not.toMatch(/<img/i);
    expect(html).toContain(`<b>${ESCAPED}</b>`);
  });

  it('the block confirmation shows the e-mail as text', () => {
    component.toggleBlock(row());

    const html = contentOfOnlyCall();
    expect(html).not.toMatch(/<img/i);
    expect(html).toBe(
      `Block <b>${ESCAPED}</b>? They will be unable to sign in until unblocked.`,
    );
  });

  it('the unblock confirmation shows the e-mail as text', () => {
    component.toggleBlock(row({ blockedAt: '2024-02-01T00:00:00Z' }));

    const html = contentOfOnlyCall();
    expect(html).not.toMatch(/<img/i);
    expect(html).toBe(`Unblock <b>${ESCAPED}</b> and restore access?`);
  });

  it('the delete confirmation shows the e-mail as text', () => {
    component.confirmDelete(row());

    const html = contentOfOnlyCall();
    expect(html).not.toMatch(/<img/i);
    expect(html).toBe(`Delete <b>${ESCAPED}</b>? This removes the user.`);
  });

  it('an ordinary e-mail address is shown unchanged', () => {
    component.confirmDelete(row({ email: 'alice@example.com' }));

    expect(contentOfOnlyCall()).toBe('Delete <b>alice@example.com</b>? This removes the user.');
  });
});
