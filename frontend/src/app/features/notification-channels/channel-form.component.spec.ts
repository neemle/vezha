import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { NZ_MODAL_DATA, NzModalRef } from 'ng-zorro-antd/modal';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { ChannelFormComponent, ChannelFormData } from './channel-form.component';
import { CHANNEL_KINDS, channelKind } from '../../core/models/channel-kind-catalog';
import { ClusterChannel } from '../../core/models/notification-channel.model';
import { ALL_KIND_IDS, CANARY, apiChannel, requiredValues, validValue } from './testing/channel-fixtures.testing';
import en from '../../../../public/assets/i18n/en.json';

/**
 * VEZHA-208 S7c: the generated create / edit dialog. HTTP is the real `ClusterChannelService` over
 * HttpTestingController, so every body asserted here is what would go on the wire; the texts are
 * the real en.json.
 */
describe('ChannelFormComponent (VEZHA-208 S7c)', () => {
  const CLUSTER = 'cluster-1';
  let fixture: ComponentFixture<ChannelFormComponent>;
  let component: ChannelFormComponent;
  let http: HttpTestingController;
  let ref: { close: ReturnType<typeof vi.fn> };
  let translate: TranslateService;

  async function open(channel: ClusterChannel | null = null): Promise<void> {
    ref = { close: vi.fn() };
    const data: ChannelFormData = { clusterId: CLUSTER, channel };
    await TestBed.configureTestingModule({
      imports: [ChannelFormComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: NZ_MODAL_DATA, useValue: data },
        { provide: NzModalRef, useValue: ref },
      ],
    }).compileComponents();
    translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', en);
    translate.use('en');
    http = TestBed.inject(HttpTestingController);
    fixture = TestBed.createComponent(ChannelFormComponent);
    component = fixture.componentInstance;
    await settle();
  }

  const el = (): HTMLElement => fixture.nativeElement as HTMLElement;
  const q = (id: string): HTMLElement | null => el().querySelector(`[data-testid="${id}"]`);
  const input = (name: string): HTMLInputElement | null =>
    el().querySelector<HTMLInputElement>(`[data-testid="channel-input-${name}"]`);
  const field = (name: string): HTMLElement | null => el().querySelector(`[data-field="${name}"]`);

  async function settle(): Promise<void> {
    for (let i = 0; i < 3; i++) {
      fixture.detectChanges();
      await fixture.whenStable();
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
    fixture.detectChanges();
  }

  async function typeInto(target: HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement, text: string): Promise<void> {
    target.value = text;
    target.dispatchEvent(new Event('input', { bubbles: true }));
    target.dispatchEvent(new Event('change', { bubbles: true }));
    await settle();
  }

  async function click(testId: string): Promise<void> {
    (q(testId) as HTMLElement).click();
    await settle();
  }

  async function pick(kindId: string): Promise<void> {
    component.onKind(kindId);
    await settle();
  }

  async function fillRequired(kindId: string): Promise<void> {
    const kind = channelKind(kindId)!;
    for (const [name, value] of Object.entries(requiredValues(kind))) {
      const target = input(name);
      if (target) await typeInto(target, value);
    }
  }

  const submit = async (): Promise<void> => {
    (el().querySelector('form') as HTMLFormElement).dispatchEvent(new Event('submit', { cancelable: true }));
    await settle();
  };

  afterEach(() => {
    http.verify();
  });

  // ---------------------------------------------------------------------------------------------
  describe('create: the fields are generated from the catalog', () => {
    it('starts with only the kind chooser, labelled', async () => {
      await open();
      expect(q('channel-form-kind')).not.toBeNull();
      expect(el().querySelector('label[for$="-kind"]')?.textContent?.trim()).toBe('Kind of channel');
      expect(el().querySelectorAll('[data-field]').length).toBe(0);
      expect((q('channel-form-save') as HTMLButtonElement).disabled).toBe(true);
    });

    for (const kind of CHANNEL_KINDS) {
      it(`${kind.kind}: one labelled control per catalog field, masked when secret`, async () => {
        await open();
        await pick(kind.kind);
        const fields = Array.from(el().querySelectorAll('[data-field]')).map((e) => e.getAttribute('data-field'));
        expect(fields).toEqual(kind.fields.map((f) => f.name));
        for (const f of kind.fields) {
          const row = field(f.name)!;
          const control = row.querySelector<HTMLElement>('input, textarea, select')!;
          expect(control, `${kind.kind}.${f.name}`).not.toBeNull();
          // a <label for> names the control
          const label = row.querySelector<HTMLLabelElement>('label')!;
          expect(label.getAttribute('for')).toBe(control.id);
          expect(label.textContent).toContain(en.channels.field[f.name as keyof typeof en.channels.field]);
          if (f.secret) {
            expect(control.getAttribute('type'), `${kind.kind}.${f.name}`).toBe('password');
            expect(row.textContent).toContain('secret');
          } else {
            expect(control.getAttribute('type')).not.toBe('password');
          }
          expect(control.getAttribute('autocomplete')).toBe('off');
          // S7c QA: a password manager (LastPass, 1Password, Bitwarden) is told to leave a secret alone; chrome ignores autocomplete=off on a password input
          for (const attr of ['data-lpignore', 'data-1p-ignore', 'data-bwignore']) {
            expect(control.getAttribute(attr), `${kind.kind}.${f.name} ${attr}`).toBe(f.secret ? 'true' : null);
          }
          if (control instanceof HTMLInputElement && f.secret) expect(control.getAttribute('spellcheck')).toBe('false');
          // required fields are announced
          if (f.required) expect(row.querySelector('.sr-only')?.textContent).toContain('required');
          if (f.required && control instanceof HTMLInputElement) expect(control.getAttribute('aria-required')).toBe('true');
        }
      });
    }

    it('shows the help text of the kind and a documentation link that opens safely', async () => {
      await open();
      await pick('slack');
      expect(q('channel-form-help')?.textContent).toContain(en.channels.kind.slack.help);
      const a = q('channel-form-docs') as HTMLAnchorElement;
      expect(a.getAttribute('href')).toBe('https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks');
      expect(a.getAttribute('target')).toBe('_blank');
      expect(a.getAttribute('rel')).toBe('noopener noreferrer');
      expect(a.textContent?.trim()).toBe('Slack documentation');
    });

    it('shows no documentation link for the generic webhook (there is no public service page)', async () => {
      await open();
      await pick('webhook');
      expect(q('channel-form-docs')).toBeNull();
    });

    it('describes a field by its hint (aria-describedby points at the hint)', async () => {
      await open();
      await pick('ntfy');
      const topic = input('topic')!;
      const hintId = topic.getAttribute('aria-describedby')!.split(' ')[0];
      expect(el().querySelector(`#${hintId}`)?.textContent).toContain(en.channels.hint.ntfy.topic);
    });

    it('warns about a real incident for PagerDuty and Opsgenie only', async () => {
      await open();
      for (const id of ALL_KIND_IDS) {
        await pick(id);
        expect(q('channel-form-incident') !== null, id).toBe(id === 'pagerduty' || id === 'opsgenie');
      }
    });

    it('offers the server default as a placeholder or default option, never as a value', async () => {
      await open();
      await pick('ntfy');
      expect(input('server')!.value).toBe('');
      expect(input('server')!.getAttribute('placeholder')).toBe('https://ntfy.sh');
      await pick('opsgenie');
      const region = el().querySelector<HTMLSelectElement>('[data-testid="channel-input-region"]')!;
      expect(region.value).toBe('');
      expect(Array.from(region.options).map((o) => o.value)).toEqual(['', 'us', 'eu']);
      expect(region.options[0].textContent).toContain('Default (us)');
    });

    it('limits a secret input to the length rule of its field (maxlength)', async () => {
      await open();
      await pick('webhook');
      expect(input('secret')!.getAttribute('maxlength')).toBe('256');
      expect(input('bearer_token')!.getAttribute('maxlength')).toBe('512');
      // S7c QA: an address carries the server's 2048-character limit too (the adapters' MAX_URL_CHARS)
      expect(input('url')!.getAttribute('maxlength')).toBe('2048');
      expect(input('body_template')!.hasAttribute('maxlength')).toBe(false);
    });

    for (const [kindId, name] of [['matrix', 'homeserver'], ['ntfy', 'server'], ['gotify', 'server']]) {
      it(`${kindId}.${name}: a query or a fragment is refused on the spot with the server's words, and nothing is sent (S7b-2 QA F-2)`, async () => {
        await open();
        await pick(kindId);
        await fillRequired(kindId);
        const target = input(name)!;
        await typeInto(target, `https://host.example/message?token=${CANARY}`);
        target.dispatchEvent(new Event('blur'));
        await submit();
        http.expectNone(() => true); // the dialog sent nothing
        const err = q(`channel-error-${name}`)!;
        expect(err.textContent).toContain('query or a fragment');
        expect(err.textContent).toContain('A token goes in its own secret field');
        expect(err.textContent).not.toContain(CANARY);
        expect(target.getAttribute('aria-invalid')).toBe('true');
        expect(q('channel-form-summary')).not.toBeNull();
        await typeInto(target, 'https://host.example/#frag');
        expect(q(`channel-error-${name}`)).not.toBeNull();
        await typeInto(target, 'https://host.example/base');
        expect(q(`channel-error-${name}`)).toBeNull();
      });
    }

    it('has the delivery options: enabled, minimum severity, retry bounds and a 100 character name', async () => {
      await open();
      await pick('slack');
      expect((q('channel-form-enabled') as HTMLInputElement).checked).toBe(true);
      expect((q('channel-form-attempts') as HTMLInputElement).value).toBe('5');
      expect((q('channel-form-backoff') as HTMLInputElement).value).toBe('30');
      expect(q('channel-form-attempts')!.getAttribute('min')).toBe('1');
      expect(q('channel-form-attempts')!.getAttribute('max')).toBe('10');
      expect(q('channel-form-backoff')!.getAttribute('max')).toBe('3600');
      expect(q('channel-form-name')!.getAttribute('maxlength')).toBe('100');
      expect(el().querySelector('fieldset.options legend')?.textContent?.trim()).toBe('Delivery');
    });

    it('switching the kind forgets what was typed (a secret typed for one kind is not kept for another)', async () => {
      await open();
      await pick('webhook');
      await typeInto(input('secret')!, CANARY + CANARY);
      await pick('slack');
      await pick('webhook');
      expect(input('secret')!.value).toBe('');
      expect(JSON.stringify(component.form())).not.toContain(CANARY);
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('create: validation blocks the save, in words', () => {
    it('sends nothing for an empty form, shows the summary and the field error, and focuses the first problem', async () => {
      await open();
      await pick('slack');
      await submit();
      http.expectNone(() => true);
      expect(q('channel-form-summary')?.textContent).toContain('Nothing was sent');
      expect(q('channel-form-summary')?.getAttribute('role')).toBe('alert');
      expect(q('channel-error-url')?.textContent).toContain('required');
      expect(input('url')!.getAttribute('aria-invalid')).toBe('true');
      expect(document.activeElement).toBe(input('url'));
    });

    it('says what is wrong with a value without echoing it', async () => {
      await open();
      await pick('slack');
      await typeInto(input('url')!, `https://evil.example.org/${CANARY}`);
      await submit();
      http.expectNone(() => true);
      const text = q('channel-error-url')!.textContent!;
      expect(text).toContain('hooks.slack.com');
      expect(text).not.toContain(CANARY);
    });

    it('shows an error after the field is left (blur), not while it is being typed first', async () => {
      await open();
      await pick('webhook');
      expect(q('channel-error-url')).toBeNull();
      input('url')!.dispatchEvent(new Event('blur'));
      await settle();
      expect(q('channel-error-url')).not.toBeNull();
    });

    it('blocks a bad retry box and a long name', async () => {
      await open();
      await pick('slack');
      await fillRequired('slack');
      await typeInto(q('channel-form-attempts') as HTMLInputElement, '11');
      await submit();
      http.expectNone(() => true);
      expect(el().textContent).toContain('whole number from 1 to 10');
    });

    it('pushbullet: two targets are refused with one message', async () => {
      await open();
      await pick('pushbullet');
      await typeInto(input('access_token')!, validValue('pushbullet', 'access_token'));
      await typeInto(input('device_iden')!, 'abc');
      await typeInto(input('email')!, 'a@example.org');
      await submit();
      http.expectNone(() => true);
      expect(q('channel-form-atmostone')).not.toBeNull();
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('create: the request', () => {
    it('POSTs kind, config and the delivery options, then closes with the saved channel and wipes the secret', async () => {
      await open();
      await pick('webhook');
      await typeInto(input('url')!, 'https://hooks.example.org/in');
      await typeInto(input('secret')!, CANARY + CANARY);
      await typeInto(q('channel-form-name') as HTMLInputElement, '  pager  ');
      await typeInto(q('channel-form-attempts') as HTMLInputElement, '3');
      await submit();
      const req = http.expectOne(`/api/clusters/${CLUSTER}/notification-channels`);
      expect(req.request.method).toBe('POST');
      expect(req.request.body).toEqual({
        kind: 'webhook',
        config: { url: 'https://hooks.example.org/in', secret: CANARY + CANARY },
        displayName: 'pager',
        enabled: true,
        minSeverity: 'warning',
        retry: { maxAttempts: 3, backoffSeconds: 30 },
      });
      const saved = apiChannel('webhook', { id: 'new-1' });
      req.flush(saved, { status: 201, statusText: 'Created' });
      await settle();
      expect(ref.close).toHaveBeenCalledWith(saved);
      // the typed secret is gone from the form state
      expect(JSON.stringify(component.form())).not.toContain(CANARY);
    });

    it('does not send the same form twice while the first is in flight', async () => {
      await open();
      await pick('slack');
      await fillRequired('slack');
      await submit();
      await submit();
      const reqs = http.match(`/api/clusters/${CLUSTER}/notification-channels`);
      expect(reqs.length).toBe(1);
      expect((q('channel-form-save') as HTMLButtonElement).disabled).toBe(true);
      reqs[0].flush(apiChannel('slack'), { status: 201, statusText: 'Created' });
    });

    for (const kind of CHANNEL_KINDS) {
      it(`${kind.kind}: the minimum a user must type is accepted and sent as a flat string config`, async () => {
        await open();
        await pick(kind.kind);
        await fillRequired(kind.kind);
        await submit();
        const req = http.expectOne(`/api/clusters/${CLUSTER}/notification-channels`);
        const body = req.request.body as { kind: string; config: Record<string, unknown> };
        expect(body.kind).toBe(kind.kind);
        expect(Object.keys(body.config).sort()).toEqual(Object.keys(requiredValues(kind)).sort());
        for (const v of Object.values(body.config)) expect(typeof v).toBe('string');
        req.flush(apiChannel(kind.kind), { status: 201, statusText: 'Created' });
      });
    }

    it('cancel closes with nothing and forgets the typed secret', async () => {
      await open();
      await pick('webhook');
      await typeInto(input('secret')!, CANARY + CANARY);
      await click('channel-form-cancel');
      expect(ref.close).toHaveBeenCalledWith(null);
      expect(JSON.stringify(component.form())).not.toContain(CANARY);
      http.expectNone(() => true);
    });

    it('cancel of an EDIT closes with nothing too (not with the channel: the page would take that as a save)', async () => {
      await open(apiChannel('webhook'));
      field('secret')!.querySelector<HTMLButtonElement>('[data-testid="channel-secret-replace"]')!.click();
      await settle();
      await typeInto(input('secret')!, CANARY + CANARY);
      await click('channel-form-cancel');
      expect(ref.close).toHaveBeenCalledTimes(1);
      expect(ref.close).toHaveBeenCalledWith(null);
      http.expectNone(() => true);
    });

    it('forgets the typed secret when the dialog is destroyed', async () => {
      await open();
      await pick('webhook');
      await typeInto(input('secret')!, CANARY + CANARY);
      const form = component.form;
      fixture.destroy();
      expect(JSON.stringify(form())).not.toContain(CANARY);
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('edit: a secret is never shown, only "unchanged"', () => {
    it('shows every stored secret as a masked "unchanged" row with no input and no value', async () => {
      await open(apiChannel('webhook'));
      for (const name of ['url', 'secret', 'bearer_token']) {
        const row = field(name)!;
        expect(row.querySelector('[data-testid="channel-secret-kept"]'), name).not.toBeNull();
        expect(row.querySelector('input'), name).toBeNull();
        expect(row.textContent).toContain('Unchanged');
      }
      // the API's placeholder text appears nowhere on the page, and the mask is not made of it
      expect(el().innerHTML).not.toContain('********');
      expect(Array.from(el().querySelectorAll('input,textarea')).map((i) => (i as HTMLInputElement).value).join('')).not.toContain('*');
    });

    it('the bullets of a kept secret are decoration for a screen reader (aria-hidden), the group has the field\'s name (S7c QA: plant E07 survived)', async () => {
      await open(apiChannel('webhook'));
      for (const name of ['url', 'secret', 'bearer_token']) {
        const row = field(name)!;
        expect(row.querySelector('.mask')?.getAttribute('aria-hidden'), name).toBe('true');
        const group = row.querySelector('[data-testid="channel-secret-kept"]')!;
        expect(group.getAttribute('role')).toBe('group');
        expect(group.getAttribute('aria-label') ?? '').not.toBe('');
      }
    });

    it('starts from the stored plain fields and delivery options', async () => {
      const channel = apiChannel('mattermost', { displayName: 'chat', minSeverity: 'critical', enabled: false, retry: { maxAttempts: 2, backoffSeconds: 60 } });
      await open(channel);
      expect(input('channel')!.value).toBe('#ops');
      expect(input('username')!.value).toBe('bot');
      expect((q('channel-form-name') as HTMLInputElement).value).toBe('chat');
      expect((q('channel-form-enabled') as HTMLInputElement).checked).toBe(false);
      expect((q('channel-form-attempts') as HTMLInputElement).value).toBe('2');
      expect((q('channel-form-backoff') as HTMLInputElement).value).toBe('60');
      expect((q('channel-form-save') as HTMLButtonElement).textContent).toContain('Save changes');
      expect(el().querySelector('[data-testid="channel-form-kind"]')).toBeNull();
    });

    it('does not show a real secret value even if the server sent one by mistake', async () => {
      const channel = apiChannel('slack');
      channel.config['url'] = `https://hooks.slack.com/services/${CANARY}`;
      await open(channel);
      expect(el().innerHTML).not.toContain(CANARY);
      expect(JSON.stringify(component.form())).not.toContain(CANARY);
    });

    it('PUTs only what changed: a kept secret is left out, the version is the one that was read', async () => {
      await open(apiChannel('webhook'));
      await typeInto(q('channel-form-name') as HTMLInputElement, 'renamed');
      await submit();
      const req = http.expectOne(`/api/clusters/${CLUSTER}/notification-channels/chan-webhook`);
      expect(req.request.method).toBe('PUT');
      expect(req.request.body).toEqual({
        expectedVersion: 3,
        config: { body_template: '{"text":"x"}' },
        displayName: 'renamed',
        enabled: true,
        minSeverity: 'warning',
        retry: { maxAttempts: 5, backoffSeconds: 30 },
      });
      expect(JSON.stringify(req.request.body)).not.toContain('*');
      req.flush(apiChannel('webhook', { version: 4 }));
      await settle();
      expect(ref.close).toHaveBeenCalled();
    });

    it('Replace opens an empty password input and focuses it; sending then carries only the new value', async () => {
      await open(apiChannel('webhook'));
      await click('channel-secret-replace');
      // the first Replace button belongs to `url`
      const url = input('url')!;
      expect(url.getAttribute('type')).toBe('password');
      expect(url.value).toBe('');
      expect(document.activeElement).toBe(url);
      await typeInto(url, 'https://new.example.org/in');
      // the destination changed while secret and bearer_token are kept: blocked, see the next case
      expect(q('channel-form-retype')).not.toBeNull();
    });

    it('"Keep the stored value" returns a replaced secret to "unchanged" and drops what was typed', async () => {
      await open(apiChannel('ntfy'));
      const replace = field('token')!.querySelector<HTMLButtonElement>('[data-testid="channel-secret-replace"]')!;
      replace.click();
      await settle();
      await typeInto(input('token')!, CANARY + CANARY);
      (q('channel-secret-cancel') as HTMLButtonElement).click();
      await settle();
      expect(field('token')!.querySelector('[data-testid="channel-secret-kept"]')).not.toBeNull();
      expect(JSON.stringify(component.form())).not.toContain(CANARY);
    });

    it('an optional secret can be removed (and the removal undone); a required one cannot', async () => {
      await open(apiChannel('ntfy'));
      expect(field('topic')!.querySelector('[data-testid="channel-secret-clear"]')).toBeNull();
      expect(field('token')!.querySelector('[data-testid="channel-secret-clear"]')).not.toBeNull();
      (field('token')!.querySelector('[data-testid="channel-secret-clear"]') as HTMLElement).click();
      await settle();
      expect(field('token')!.textContent).toContain('Will be removed');
      await submit();
      const req = http.expectOne(`/api/clusters/${CLUSTER}/notification-channels/chan-ntfy`);
      expect((req.request.body as { config: Record<string, string> }).config['token']).toBe('');
      expect('topic' in (req.request.body as { config: Record<string, string> }).config).toBe(false);
      req.flush(apiChannel('ntfy'));
    });

    it('undo restores "unchanged" and the PUT leaves the secret out again', async () => {
      await open(apiChannel('ntfy'));
      (field('token')!.querySelector('[data-testid="channel-secret-clear"]') as HTMLElement).click();
      await settle();
      (field('token')!.querySelector('[data-testid="channel-secret-undo"]') as HTMLElement).click();
      await settle();
      await submit();
      const req = http.expectOne(`/api/clusters/${CLUSTER}/notification-channels/chan-ntfy`);
      expect('token' in (req.request.body as { config: Record<string, string> }).config).toBe(false);
      req.flush(apiChannel('ntfy'));
    });

    it('an existing channel of a kind this page does not know cannot be edited, and says so', async () => {
      await open(apiChannel('slack', { kind: 'carrier-pigeon' }));
      expect(q('channel-form-unsupported')).not.toBeNull();
      expect(el().querySelectorAll('[data-field]').length).toBe(0);
      expect((q('channel-form-save') as HTMLButtonElement).disabled).toBe(true);
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('edit: changing the destination while keeping a secret', () => {
    it('webhook: a new URL makes the kept secrets be typed again, says so, and blocks the save', async () => {
      await open(apiChannel('webhook'));
      field('url')!.querySelector<HTMLButtonElement>('[data-testid="channel-secret-replace"]')!.click();
      await settle();
      await typeInto(input('url')!, 'https://new.example.org/in');
      const note = q('channel-form-retype')!;
      expect(note.getAttribute('role')).toBe('alert');
      expect(note.textContent).toContain('Signing secret');
      expect(note.textContent).toContain('Bearer token');
      // the two secrets now ask to be typed again, as inputs with a message
      expect(input('secret')).not.toBeNull();
      expect(input('bearer_token')).not.toBeNull();
      expect(q('channel-error-secret')?.textContent).toContain('enter this secret again');
      await submit();
      http.expectNone(() => true);
      expect(q('channel-form-summary')).not.toBeNull();
      expect(document.activeElement).toBe(input('secret'));
    });

    it('webhook: typing the secrets again sends them with the new URL, and the PUT is accepted by the form', async () => {
      await open(apiChannel('webhook'));
      field('url')!.querySelector<HTMLButtonElement>('[data-testid="channel-secret-replace"]')!.click();
      await settle();
      await typeInto(input('url')!, 'https://new.example.org/in');
      await typeInto(input('secret')!, 'n'.repeat(16));
      await typeInto(input('bearer_token')!, 'n'.repeat(8));
      expect(q('channel-form-retype')).toBeNull();
      await submit();
      const req = http.expectOne(`/api/clusters/${CLUSTER}/notification-channels/chan-webhook`);
      expect((req.request.body as { config: Record<string, string> }).config).toEqual({
        url: 'https://new.example.org/in',
        secret: 'n'.repeat(16),
        bearer_token: 'n'.repeat(8),
        body_template: '{"text":"x"}',
      });
      req.flush(apiChannel('webhook'));
    });

    it('ntfy: changing the (plain) server address makes topic and token be typed again', async () => {
      await open(apiChannel('ntfy'));
      await typeInto(input('server')!, 'https://ntfy.other.example.org');
      expect(q('channel-form-retype')?.textContent).toContain('Topic');
      expect(input('topic')).not.toBeNull();
      expect(input('token')).not.toBeNull();
      await submit();
      http.expectNone(() => true);
    });

    it('an optional secret that is not wanted any more can be removed instead of typed again', async () => {
      await open(apiChannel('webhook'));
      field('url')!.querySelector<HTMLButtonElement>('[data-testid="channel-secret-replace"]')!.click();
      await settle();
      await typeInto(input('url')!, 'https://new.example.org/in');
      // the required secret is only "keep" or "type": no Remove for url; the two optional ones have it
      expect(field('url')!.querySelector('[data-testid="channel-secret-remove-retype"]')).toBeNull();
      for (const name of ['secret', 'bearer_token']) {
        (field(name)!.querySelector('[data-testid="channel-secret-remove-retype"]') as HTMLElement).click();
        await settle();
        expect(field(name)!.textContent).toContain('Will be removed');
      }
      expect(q('channel-form-retype')).toBeNull();
      await submit();
      const req = http.expectOne(`/api/clusters/${CLUSTER}/notification-channels/chan-webhook`);
      expect((req.request.body as { config: Record<string, string> }).config).toEqual({
        url: 'https://new.example.org/in',
        secret: '',
        bearer_token: '',
        body_template: '{"text":"x"}',
      });
      req.flush(apiChannel('webhook'));
    });

    it('putting the old address back removes the demand (nothing was typed, so the secrets are "unchanged" again)', async () => {
      const channel = apiChannel('ntfy');
      await open(channel);
      await typeInto(input('server')!, 'https://ntfy.other.example.org');
      expect(q('channel-form-retype')).not.toBeNull();
      await typeInto(input('server')!, channel.config['server']);
      expect(q('channel-form-retype')).toBeNull();
      expect(field('topic')!.querySelector('[data-testid="channel-secret-kept"]')).not.toBeNull();
    });

    it('slack: replacing the only secret (the URL) needs no other secret and is allowed', async () => {
      await open(apiChannel('slack'));
      field('url')!.querySelector<HTMLButtonElement>('[data-testid="channel-secret-replace"]')!.click();
      await settle();
      await typeInto(input('url')!, 'https://hooks.slack.com/services/T9/B9/zzz');
      expect(q('channel-form-retype')).toBeNull();
      await submit();
      const req = http.expectOne(`/api/clusters/${CLUSTER}/notification-channels/chan-slack`);
      expect((req.request.body as { config: Record<string, string> }).config).toEqual({
        url: 'https://hooks.slack.com/services/T9/B9/zzz',
      });
      req.flush(apiChannel('slack'));
    });

    it('a name or severity change alone never asks for a secret', async () => {
      await open(apiChannel('webhook'));
      await typeInto(q('channel-form-name') as HTMLInputElement, 'x');
      expect(q('channel-form-retype')).toBeNull();
      expect(input('secret')).toBeNull();
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('the server refuses: the page says it in its own words and never echoes a value', () => {
    async function fillAndSubmit(kindId = 'slack'): Promise<ReturnType<HttpTestingController['expectOne']>> {
      await open();
      await pick(kindId);
      await fillRequired(kindId);
      await submit();
      return http.expectOne(`/api/clusters/${CLUSTER}/notification-channels`);
    }

    it('400 0x00110011 naming a field marks that field, with the page\'s text and not the server\'s', async () => {
      const req = await fillAndSubmit('slack');
      req.flush(
        { error: `invalid notification channel: url is not a ${CANARY} address`, code: '0x00110011' },
        { status: 400, statusText: 'Bad Request' },
      );
      await settle();
      expect(q('channel-error-url')?.textContent).toContain('did not accept this value');
      expect(input('url')!.getAttribute('aria-invalid')).toBe('true');
      expect(q('channel-form-error')?.textContent).toContain('did not accept the channel');
      expect(el().innerHTML).not.toContain(CANARY);
      expect(ref.close).not.toHaveBeenCalled();
    });

    it('the mark goes away when that field is edited', async () => {
      const req = await fillAndSubmit('slack');
      req.flush({ error: 'invalid notification channel: url is bad', code: '0x00110011' }, { status: 400, statusText: 'Bad Request' });
      await settle();
      expect(q('channel-error-url')).not.toBeNull();
      await typeInto(input('url')!, 'https://hooks.slack.com/services/T1/B1/zz');
      expect(q('channel-error-url')).toBeNull();
    });

    it('400 "destination changed, enter again": the named kept secrets become typed-again inputs', async () => {
      await open(apiChannel('webhook'));
      // the page does not see a change (nothing edited), the server says there is one
      await submit();
      http.expectOne(`/api/clusters/${CLUSTER}/notification-channels/chan-webhook`).flush(
        { error: 'invalid notification channel: config: the destination changed, enter again: secret, bearer_token', code: '0x00110011' },
        { status: 400, statusText: 'Bad Request' },
      );
      await settle();
      expect(input('secret')).not.toBeNull();
      expect(input('bearer_token')).not.toBeNull();
      expect(input('secret')!.value).toBe('');
      expect(q('channel-form-error')).not.toBeNull();
    });

    it('409 0x00110013 (version conflict) offers Reload, which reads the channel again and starts over from it', async () => {
      await open(apiChannel('slack'));
      await typeInto(q('channel-form-name') as HTMLInputElement, 'mine');
      await submit();
      http.expectOne(`/api/clusters/${CLUSTER}/notification-channels/chan-slack`).flush(
        { error: 'the channel changed since it was read (now at version 9)', code: '0x00110013' },
        { status: 409, statusText: 'Conflict' },
      );
      await settle();
      expect(q('channel-form-error')?.getAttribute('data-kind')).toBe('versionConflict');
      await click('channel-form-reload');
      const get = http.expectOne(`/api/clusters/${CLUSTER}/notification-channels/chan-slack`);
      expect(get.request.method).toBe('GET');
      get.flush(apiChannel('slack', { version: 9, displayName: 'theirs' }));
      await settle();
      expect((q('channel-form-name') as HTMLInputElement).value).toBe('theirs');
      expect(q('channel-form-error')).toBeNull();
      // and the next save carries the version that was just read
      await submit();
      const put = http.expectOne(`/api/clusters/${CLUSTER}/notification-channels/chan-slack`);
      expect((put.request.body as { expectedVersion: number }).expectedVersion).toBe(9);
      put.flush(apiChannel('slack', { version: 10 }));
    });

    it('503 0x00110017: an administrator message, no retry time, nothing saved', async () => {
      const req = await fillAndSubmit('webhook');
      req.flush(
        { error: 'secret storage is not configured on this server', code: '0x00110017' },
        { status: 503, statusText: 'Service Unavailable', headers: { 'Retry-After': '5' } },
      );
      await settle();
      const box = q('channel-form-error')!;
      expect(box.getAttribute('data-kind')).toBe('cipherNotConfigured');
      expect(box.textContent).toContain('Secret storage is not configured');
      expect(box.textContent).toContain('administrator');
      expect(q('channel-form-retry')).toBeNull();
      expect(ref.close).not.toHaveBeenCalled();
    });

    it('503 0x00090001 with Retry-After says when to try again', async () => {
      const req = await fillAndSubmit();
      req.flush({ error: 'x', code: '0x00090001' }, { status: 503, statusText: 'Service Unavailable', headers: { 'Retry-After': '5' } });
      await settle();
      expect(q('channel-form-retry')?.textContent).toContain('5 s');
    });

    it('409 0x00110014: the cluster is full', async () => {
      const req = await fillAndSubmit();
      req.flush({ error: 'x', code: '0x00110014' }, { status: 409, statusText: 'Conflict' });
      await settle();
      expect(q('channel-form-error')?.textContent).toContain('most channels');
    });

    it('409 0x00110018: delete and create again', async () => {
      await open(apiChannel('slack'));
      await submit();
      http.expectOne(`/api/clusters/${CLUSTER}/notification-channels/chan-slack`).flush(
        { error: 'x', code: '0x00110018' },
        { status: 409, statusText: 'Conflict' },
      );
      await settle();
      expect(q('channel-form-error')?.textContent).toContain('Delete the channel and create it again');
    });

    it('403 0x00110016: a Manager who did not create the channel is told so', async () => {
      await open(apiChannel('slack'));
      await submit();
      http.expectOne(`/api/clusters/${CLUSTER}/notification-channels/chan-slack`).flush(
        { error: 'x', code: '0x00110016' },
        { status: 403, statusText: 'Forbidden' },
      );
      await settle();
      expect(q('channel-form-error')?.textContent).toContain('only the channels they created');
    });

    it('404 0x00110012 and a network failure are said plainly and keep the form open', async () => {
      const req = await fillAndSubmit();
      req.flush({ error: 'x', code: '0x00110012' }, { status: 404, statusText: 'Not Found' });
      await settle();
      expect(q('channel-form-error')?.getAttribute('data-kind')).toBe('notFound');
      await submit();
      http.expectOne(`/api/clusters/${CLUSTER}/notification-channels`).error(new ProgressEvent('error'), { status: 0 });
      await settle();
      expect(q('channel-form-error')?.getAttribute('data-kind')).toBe('network');
      expect(ref.close).not.toHaveBeenCalled();
      expect((q('channel-form-save') as HTMLButtonElement).disabled).toBe(false);
    });

    it('whatever the server puts in a body, no part of it reaches the page', async () => {
      const req = await fillAndSubmit('webhook');
      req.flush(
        { error: `${CANARY} <img src=x onerror=alert(1)>`, code: '0x00110019', detail: CANARY },
        { status: 500, statusText: 'Internal Server Error' },
      );
      await settle();
      expect(el().innerHTML).not.toContain(CANARY);
      expect(el().querySelector('img')).toBeNull();
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('accessibility', () => {
    it('is one form with named controls: every input, select and textarea has a label that points at it', async () => {
      await open();
      await pick('twilio');
      const controls = Array.from(el().querySelectorAll<HTMLElement>('input, select, textarea')).filter(
        (c) => c.getAttribute('type') !== 'hidden',
      );
      expect(controls.length).toBeGreaterThan(8);
      for (const c of controls) {
        const label = el().querySelector(`label[for="${c.id}"]`);
        const aria = c.getAttribute('aria-label') ?? c.getAttribute('aria-labelledby');
        expect(label !== null || aria !== null, c.outerHTML.slice(0, 80)).toBe(true);
      }
    });

    it('has no positive tabindex, and every button says what it does', async () => {
      await open(apiChannel('webhook'));
      expect(el().querySelector('[tabindex]:not([tabindex="-1"]):not([tabindex="0"])')).toBeNull();
      for (const b of Array.from(el().querySelectorAll('button'))) {
        expect(['button', 'submit']).toContain(b.getAttribute('type'));
        expect((b.textContent ?? '').trim().length).toBeGreaterThan(0);
      }
    });

    it('announces a problem as an alert and ties a field error to its control', async () => {
      await open();
      await pick('slack');
      await submit();
      const errId = input('url')!.getAttribute('aria-describedby')!.split(' ').pop()!;
      expect(el().querySelector(`#${errId}`)?.textContent).toContain('required');
      expect(q('channel-form-summary')?.getAttribute('role')).toBe('alert');
    });

    it('Enter in a field submits the form (it is a real form)', async () => {
      await open();
      expect(el().querySelector('form')).not.toBeNull();
      await pick('slack');
      expect(q('channel-form-save')!.getAttribute('type')).toBe('submit');
    });

    it('turns off browser autofill for the whole form', async () => {
      await open();
      expect(el().querySelector('form')!.getAttribute('autocomplete')).toBe('off');
    });
  });
});
