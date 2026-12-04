import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, signal } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { NotificationChannelsComponent } from './notification-channels.component';
import { AuthService } from '../../core/auth/auth.service';
import { ChannelKindSpec } from '../../core/models/channel-kind-catalog';
import { ClusterChannel } from '../../core/models/notification-channel.model';
import { REDACTED_SECRET, TEST_CATALOG, apiChannel, catalogWire, validValue } from './testing/channel-fixtures.testing';
import en from '../../../../public/assets/i18n/en.json';

/**
 * VEZHA-208 S7c: the CANARY spec. The requirement: no secret value ever reaches the DOM (while it
 * is typed, after the dialog closes, in an error), the console, browser storage, a cookie, the URL,
 * a toast or a status line, whether the request succeeds or the server refuses it (even a server
 * that echoes the secrets back in its error body, or in a header).
 *
 * The secrets here are the VALID values of the fields (the catalog's rules would refuse an arbitrary
 * canary string in a token of a fixed format), made distinct per field where the format allows, and
 * the check is on the values themselves. The dialog is the REAL one (NzModalService, in the overlay
 * of the document), the page is the real page, the HTTP is HttpTestingController.
 *
 * Planted failures: make `ChannelFormComponent.initialFormValues` copy a secret from the answer;
 * write the typed secret to the status line, a toast, `console.*`, `localStorage` or the URL; put a
 * secret into an attribute (`[attr.value]`, `title`); echo the server's `error` text in the dialog.
 */
describe('no secret reaches the DOM, the console, storage, the URL or a toast (VEZHA-208 S7c)', () => {
  const CLUSTER = 'cluster-1';
  const ME = 'user-1';
  const BASE = `/api/clusters/${CLUSTER}/notification-channels`;

  let fixture: ComponentFixture<NotificationChannelsComponent>;
  let http: HttpTestingController;
  let message: { success: ReturnType<typeof vi.fn>; error: ReturnType<typeof vi.fn> };
  let consoleSpies: ReturnType<typeof vi.spyOn>[];
  let startUrl = '';

  async function boot(channels: ClusterChannel[]): Promise<void> {
    message = { success: vi.fn(), error: vi.fn() };
    consoleSpies = (['log', 'info', 'warn', 'error', 'debug', 'trace'] as const).map((m) =>
      vi.spyOn(console, m).mockImplementation(() => undefined),
    );
    await TestBed.configureTestingModule({
      imports: [NotificationChannelsComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        { provide: NzMessageService, useValue: message },
        { provide: AuthService, useValue: { currentUser: signal({ id: ME, email: 'me@example.org', name: 'Me', isPlatformAdmin: false }) } },
      ],
    }).compileComponents();
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', en);
    translate.use('en');
    http = TestBed.inject(HttpTestingController);
    startUrl = window.location.href;
    fixture = TestBed.createComponent(NotificationChannelsComponent);
    fixture.componentRef.setInput('clusterId', CLUSTER);
    fixture.detectChanges();
    http.expectOne(`/api/clusters/${CLUSTER}/my-role`).flush({ role: 'Owner', isPlatformAdmin: false });
    await settle();
    http.expectOne(BASE).flush(channels);
    http.expectOne(`/api/clusters/${CLUSTER}/notification-channel-kinds`).flush(catalogWire());
    http.match(`/api/clusters/${CLUSTER}/members`).forEach((r) => r.flush([]));
    await settle();
    await answerHistory();
  }

  /** The log asks for its first page when it appears (a list with at least one channel): answer it. */
  async function answerHistory(): Promise<void> {
    http.match((r) => r.url === `/api/clusters/${CLUSTER}/notification-deliveries`).filter((r) => !r.cancelled).forEach((r) => r.flush([]));
    await settle();
  }

  async function settle(): Promise<void> {
    for (let i = 0; i < 3; i++) {
      fixture.detectChanges();
      await fixture.whenStable();
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
    fixture.detectChanges();
  }

  /** jsdom plays no CSS animation: end the leave animation so the dialog is destroyed and restores focus. */
  async function finishDialogAnimations(): Promise<void> {
    for (const dialog of Array.from(document.body.querySelectorAll('.ant-modal'))) {
      dialog.dispatchEvent(new Event('animationend'));
    }
    await settle();
  }

  const body = (): HTMLElement => document.body;
  const q = (testId: string): HTMLElement | null => body().querySelector(`[data-testid="${testId}"]`);
  const input = (name: string): HTMLInputElement | null => body().querySelector(`[data-testid="channel-input-${name}"]`);

  async function typeInto(target: HTMLInputElement | HTMLTextAreaElement, text: string): Promise<void> {
    target.value = text;
    target.dispatchEvent(new Event('input', { bubbles: true }));
    await settle();
  }

  async function pickKind(kind: string): Promise<void> {
    // the kind chooser is an ng-zorro select: the dialog component's method is the path its change event takes
    const modal = (fixture.componentInstance as unknown as { modal: NzModalService }).modal;
    const content = modal.openModals[0].getContentComponent() as unknown as { onKind(id: string): void };
    content.onKind(kind);
    await settle();
  }

  /** The values this flow types as secrets, one per secret field. */
  function secretsOf(kind: ChannelKindSpec): Record<string, string> {
    const out: Record<string, string> = {};
    for (const f of kind.fields) if (f.secret) out[f.name] = validValue(kind, f.name);
    return out;
  }

  /** Every place a secret must never be, as one string per place. */
  function placesOf(): Record<string, string> {
    const storage = (s: Storage): string => {
      let all = '';
      for (let i = 0; i < s.length; i++) all += `${s.key(i)}=${s.getItem(s.key(i)!)};`;
      return all;
    };
    return {
      'the DOM (markup)': body().innerHTML,
      'the DOM (text)': body().textContent ?? '',
      'the console': JSON.stringify(consoleSpies.map((s) => s.mock.calls)),
      localStorage: storage(window.localStorage),
      sessionStorage: storage(window.sessionStorage),
      'the cookie': document.cookie,
      'the URL': window.location.href + JSON.stringify(window.history.state ?? ''),
      'the toasts': JSON.stringify([message.success.mock.calls, message.error.mock.calls]),
    };
  }

  function expectClean(secrets: string[], what: string): void {
    for (const [place, text] of Object.entries(placesOf())) {
      for (const secret of secrets) {
        expect(text.includes(secret), `${what}: a secret is in ${place}`).toBe(false);
      }
    }
    expect(window.location.href).toBe(startUrl);
  }

  /** A secret that is not valid for the destination of the other kinds (so only its own field holds it). */
  const distinct = (secrets: Record<string, string>): string[] =>
    Object.values(secrets).filter((s) => s.length >= 8);

  async function dialogOf(): Promise<void> {
    (q('channels-add') as HTMLButtonElement).click();
    await settle();
    await settle();
    expect(body().querySelector('app-channel-form')).not.toBeNull();
  }

  afterEach(async () => {
    // the log of a list that gained its first channel (a successful create) asks for its first page: not this spec's subject
    http.match((r) => r.url === `/api/clusters/${CLUSTER}/notification-deliveries`).filter((r) => !r.cancelled).forEach((r) => r.flush([]));
    http.verify();
    consoleSpies.forEach((s) => s.mockRestore());
    // close anything left open so the next spec starts on a clean overlay
    for (const dialog of Array.from(document.body.querySelectorAll('.ant-modal-wrap'))) dialog.remove();
  });

  it('the placeholder of the API is not shown anywhere on the page or in the dialog of an existing channel', async () => {
    const channel = apiChannel('webhook', { id: 'c-wh' });
    await boot([channel]);
    expect(channel.config['url']).toBe(REDACTED_SECRET);
    expect(body().innerHTML).not.toContain('********');
    (body().querySelector('[data-testid="channel-edit"]') as HTMLButtonElement).click();
    await settle();
    await settle();
    expect(q('channel-form')).not.toBeNull();
    expect(body().innerHTML).not.toContain('********');
    expect(body().textContent).not.toContain('********');
    for (const i of Array.from(body().querySelectorAll<HTMLInputElement>('input,textarea'))) {
      expect(i.value).not.toContain('*');
    }
  });

  describe('create, for each of the fourteen kinds', () => {
    for (const kind of TEST_CATALOG.kinds) {
      it(`${kind.kind}: typed secrets stay out of every place, through a refusal that echoes them and through success`, async () => {
        await boot([]);
        await dialogOf();
        await pickKind(kind.kind);
        const secrets = secretsOf(kind);
        const all = distinct(secrets);
        // type every required field and every secret (the optional ones too)
        for (const f of kind.fields) {
          if (!f.required && !f.secret) continue;
          const target = input(f.name);
          if (target) await typeInto(target, validValue(kind, f.name));
        }
        expectClean(all, `${kind.kind} while typing`);

        // the server refuses and ECHOES the secrets in its error body and in a header
        const echoed = JSON.stringify(secrets);
        await submitForm();
        const first = http.expectOne(BASE);
        first.flush(
          { error: `invalid notification channel: url: ${echoed}`, code: '0x00110011', detail: echoed },
          { status: 400, statusText: 'Bad Request', headers: { 'X-Echo': echoed } },
        );
        await settle();
        expectClean(all, `${kind.kind} after a refusal that echoes them`);
        expect(q('channel-form-error')).not.toBeNull();

        // a 500 with the secrets in the body
        await submitForm();
        http.expectOne(BASE).flush({ error: echoed, code: '0x00110019' }, { status: 500, statusText: 'x' });
        await settle();
        expectClean(all, `${kind.kind} after a 500 that echoes them`);

        // success: the dialog closes; the answer holds the placeholder, never the secrets
        await submitForm();
        const req = http.expectOne(BASE);
        expect(JSON.stringify(req.request.body)).toContain(all[0]); // the wire is the one place they go
        req.flush(apiChannel(kind.kind, { id: 'c-new' }), { status: 201, statusText: 'Created' });
        await settle();
        await finishDialogAnimations();
        expect(body().querySelector('app-channel-form')).toBeNull();
        expectClean(all, `${kind.kind} after the dialog closed`);
        // the page keeps the channel with its placeholders only
        const list = (fixture.componentInstance as unknown as { channels(): ClusterChannel[] }).channels();
        expect(JSON.stringify(list)).not.toContain(all[0]);
      });
    }
  });

  async function submitForm(): Promise<void> {
    (q('channel-form') as HTMLFormElement).dispatchEvent(new Event('submit', { cancelable: true }));
    await settle();
  }

  describe('edit', () => {
    it('a secret typed to replace a stored one stays out of every place, also after a version conflict that echoes it', async () => {
      const channel = apiChannel('slack', { id: 'c-slack' });
      await boot([channel]);
      (body().querySelector('[data-testid="channel-edit"]') as HTMLButtonElement).click();
      await settle();
      await settle();
      (body().querySelector('[data-testid="channel-secret-replace"]') as HTMLButtonElement).click();
      await settle();
      const secret = 'https://hooks.slack.com/services/T7/B7/replacementvalue';
      await typeInto(input('url')!, secret);
      expectClean([secret], 'slack replace while typing');
      await submitForm();
      http.expectOne(`${BASE}/c-slack`).flush(
        { error: `the channel changed ${secret}`, code: '0x00110013' },
        { status: 409, statusText: 'Conflict' },
      );
      await settle();
      expectClean([secret], 'slack replace after a conflict');
      // reload: the form starts over from the server and the typed secret is wiped
      (q('channel-form-reload') as HTMLButtonElement).click();
      await settle();
      http.expectOne(`${BASE}/c-slack`).flush(apiChannel('slack', { id: 'c-slack', version: 9 }));
      await settle();
      expectClean([secret], 'slack replace after the reload');
      expect(body().textContent).not.toContain('********');
    });

    it('Escape closes the dialog and wipes what was typed', async () => {
      const channel = apiChannel('webhook', { id: 'c-wh' });
      await boot([channel]);
      (body().querySelector('[data-testid="channel-edit"]') as HTMLButtonElement).click();
      await settle();
      await settle();
      (body().querySelector('[data-testid="channel-secret-replace"]') as HTMLButtonElement).click();
      await settle();
      const secret = 'https://typed.example.org/secret-path-zzz';
      await typeInto(input('url')!, secret);
      body().querySelector('.ant-modal-wrap')?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', keyCode: 27, bubbles: true }));
      await settle();
      await finishDialogAnimations();
      expect(body().querySelector('app-channel-form')).toBeNull();
      expectClean([secret], 'webhook after Escape');
    });
  });

  describe('the dialog (focus and naming)', () => {
    it('is a dialog with a name and aria-modal, takes focus inside, and returns it to the Add button when closed', async () => {
      await boot([]);
      const add = q('channels-add') as HTMLButtonElement;
      add.focus();
      await dialogOf();
      const dialog = body().querySelector('[role="dialog"]') as HTMLElement;
      expect(dialog).not.toBeNull();
      expect(dialog.getAttribute('aria-label')).toBe('Add notification channel');
      expect(dialog.getAttribute('aria-modal')).toBe('true');
      await finishDialogAnimations();
      expect(dialog.contains(document.activeElement), 'focus is inside the dialog').toBe(true);
      (q('channel-form-cancel') as HTMLButtonElement).click();
      await settle();
      await finishDialogAnimations();
      expect(body().querySelector('app-channel-form')).toBeNull();
      expect(document.activeElement).toBe(add);
    });

    it('cannot be closed by a click on the mask (a half-typed secret is not lost by a stray click)', async () => {
      await boot([]);
      await dialogOf();
      const mask = body().querySelector('.ant-modal-wrap') as HTMLElement;
      mask.dispatchEvent(new MouseEvent('click', { bubbles: true }));
      await settle();
      expect(body().querySelector('app-channel-form')).not.toBeNull();
    });
  });

  it('keeps the tests honest: the checker finds a secret that IS planted in a place', async () => {
    await boot([]);
    const secret = 'planted-secret-value-123';
    const spy = consoleSpies[0];
    spy('x', secret);
    window.localStorage.setItem('k', secret);
    try {
      const places = placesOf();
      expect(places['the console']).toContain(secret);
      expect(places['localStorage']).toContain(secret);
      expect(() => expectClean([secret], 'planted')).toThrow();
    } finally {
      window.localStorage.removeItem('k');
    }
  });
});
