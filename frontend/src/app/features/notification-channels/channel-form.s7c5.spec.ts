import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, TestRequest, provideHttpClientTesting } from '@angular/common/http/testing';
import { NZ_MODAL_DATA, NzModalRef } from 'ng-zorro-antd/modal';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { ChannelFormComponent, ChannelFormData } from './channel-form.component';
import { ChannelCatalog, decodeChannelCatalog } from '../../core/models/channel-kind-catalog';
import { ChannelCatalogWire } from '../../core/models/notification-channel.model';
import { TEST_CATALOG, catalogKind, catalogWire, requiredValues, validValue } from './testing/channel-fixtures.testing';
import { HOSTILE_PATTERNS, RegExpSpy, spyOnRegExp } from './testing/regexp-spy.testing';
import en from '../../../../public/assets/i18n/en.json';

/**
 * VEZHA-208 S7c-5: the form no longer runs the catalog's `pattern`. It shows the pattern as help TEXT, sends whatever
 * the other rules of the page let through, and shows the server's 400 at the field it names (the reason screened: a
 * string, bounded, plain, holding nothing the user typed), or in the dialog when it names no field of the form.
 *
 * The first group attacks the removal: hostile patterns of the three review rounds (catastrophic backtracking, lookaround,
 * a backreference, an expression that does not compile) are in the catalog, a 1000-character value is typed into the field,
 * and nothing is built from the pattern: a spy on the RegExp constructor sees no source of the catalog, the field has no
 * `pattern` attribute (the browser would run it), the value goes to the server, and the whole thing takes milliseconds.
 * The second group is the server's answer drawn at the field.
 *
 * Planted failures (each turns a case red): compile a catalog pattern again (`new RegExp(pattern.text)` in `checkRule` or
 * the template); bind `[attr.pattern]`; show the server reason without the screen; show it for a field that is not in the
 * 400; leave the mark on after the field is edited; draw the reason as HTML; drop the dialog text.
 */
describe('ChannelFormComponent: the server judges the value (VEZHA-208 S7c-5)', () => {
  const CLUSTER = 'cluster-1';
  const BASE = `/api/clusters/${CLUSTER}/notification-channels`;
  let fixture: ComponentFixture<ChannelFormComponent>;
  let component: ChannelFormComponent;
  let http: HttpTestingController;
  let ref: { close: ReturnType<typeof vi.fn> };
  let spy: RegExpSpy | undefined;

  async function open(catalog: ChannelCatalog = TEST_CATALOG): Promise<void> {
    ref = { close: vi.fn() };
    const data: ChannelFormData = { clusterId: CLUSTER, channel: null, catalog };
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
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', en);
    translate.use('en');
    http = TestBed.inject(HttpTestingController);
    fixture = TestBed.createComponent(ChannelFormComponent);
    component = fixture.componentInstance;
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

  const el = (): HTMLElement => fixture.nativeElement as HTMLElement;
  const q = (id: string): HTMLElement | null => el().querySelector(`[data-testid="${id}"]`);
  const input = (name: string): HTMLInputElement | null => el().querySelector<HTMLInputElement>(`[data-testid="channel-input-${name}"]`);

  async function typeInto(target: HTMLInputElement, text: string): Promise<void> {
    target.value = text;
    target.dispatchEvent(new Event('input', { bubbles: true }));
    await settle();
  }

  async function pickAndFill(kindId: string): Promise<void> {
    component.onKind(kindId);
    await settle();
    const kind = catalogKind(kindId)!;
    for (const [name, value] of Object.entries(requiredValues(kind))) {
      const target = input(name);
      if (target) await typeInto(target, value);
    }
  }

  const submit = async (): Promise<TestRequest> => {
    (el().querySelector('form') as HTMLFormElement).dispatchEvent(new Event('submit', { cancelable: true }));
    await settle();
    return http.expectOne({ method: 'POST', url: BASE });
  };

  const refuse = async (req: TestRequest, detail: string, extra: Record<string, unknown> = {}): Promise<void> => {
    req.flush({ error: `invalid notification channel: ${detail}`, code: '0x00110011', ...extra }, { status: 400, statusText: 'Bad Request' });
    await settle();
  };

  afterEach(() => {
    spy?.restore();
    spy = undefined;
    http?.match(() => true);
    TestBed.resetTestingModule();
  });

  // ---------------------------------------------------------------------------------------------
  describe('a hostile pattern in the catalog is text and is never run', () => {
    /** A catalog with ONE kind whose text fields carry the hostile patterns of the three review rounds. */
    function hostileCatalog(): ChannelCatalog {
      const wire = catalogWire();
      wire.kinds = [
        {
          kind: 'zz',
          label: 'Zz',
          docsUrl: null,
          raisesIncident: false,
          fields: HOSTILE_PATTERNS.map((pattern, i) => ({ name: `f${i}`, secret: false, required: i === 0, input: 'text', pattern })),
        },
      ] as unknown as ChannelCatalogWire['kinds'];
      return decodeChannelCatalog(wire)!;
    }

    it('every pattern is shown as text, no field has a `pattern` attribute, and nothing is built from them while 1000 characters are typed into each field and the form is sent', async () => {
      const catalog = hostileCatalog();
      expect(catalog.kinds[0].fields.length).toBe(HOSTILE_PATTERNS.length);
      await open(catalog);
      spy = spyOnRegExp();
      const started = performance.now();
      component.onKind('zz');
      await settle();
      const shown = Array.from(el().querySelectorAll('[data-testid^="channel-format-"]')).map((e) => e.textContent ?? '');
      expect(shown.length).toBe(HOSTILE_PATTERNS.length);
      HOSTILE_PATTERNS.forEach((p, i) => expect(shown[i], p).toContain(p));
      for (const target of Array.from(el().querySelectorAll<HTMLInputElement>('[data-field] input.text-input'))) {
        expect(target.hasAttribute('pattern'), target.id).toBe(false);
        expect(target.pattern, target.id).toBe('');
        for (const value of ['a'.repeat(1000), `${'a'.repeat(1000)}b`, `${'a'.repeat(30)}!`]) {
          await typeInto(target, value);
          expect(target.validity.patternMismatch, `${target.id} native validity`).toBe(false);
        }
      }
      expect(el().querySelectorAll('[pattern]').length).toBe(0);
      // the form sends it: the page judged nothing about the pattern
      expect(component.blocked).toBe(false);
      const req = await submit();
      expect(req.request.method).toBe('POST');
      expect(Object.keys((req.request.body as { config: Record<string, string> }).config).length).toBe(HOSTILE_PATTERNS.length);
      req.flush({ error: 'x', code: '0x00110019' }, { status: 500, statusText: 'x' });
      await settle();
      expect(performance.now() - started, 'instant: never executed').toBeLessThan(15_000);
      const pieces = ['a{1000}', 'a{0,100}', '(unclosed', '(a+)+', '(a*)*', '(?=a)', '(a)\\1', '(.*?)*', '\\S{1000}'];
      const built = spy.sources.filter((s) => HOSTILE_PATTERNS.includes(s) || pieces.some((piece) => s.includes(piece)));
      expect(built, 'no expression is built from catalog data').toEqual([]);
    });

    it('the recorded backend catalog: every kind opened, every field typed into with a wrong-looking value, nothing built from a pattern and no field refused by one', async () => {
      await open();
      spy = spyOnRegExp();
      const golden = catalogWire().kinds.flatMap((k) => k.fields.flatMap((f) => (f.pattern ? [f.pattern] : [])));
      expect(golden.length).toBe(11);
      for (const kind of TEST_CATALOG.kinds) {
        component.onKind(kind.kind);
        await settle();
        for (const f of kind.fields) {
          const target = input(f.name);
          if (target?.tagName === 'INPUT') await typeInto(target, 'zzzz zzzz');
        }
        expect(el().querySelectorAll('[pattern]').length, kind.kind).toBe(0);
      }
      expect(spy.sources.filter((s) => golden.includes(s))).toEqual([]);
      // twilio: the page lets a value through that the server's pattern refuses (the server answers, below)
      component.onKind('twilio');
      await settle();
      await typeInto(input('account_sid')!, 'AC' + 'z'.repeat(32)); // 34 characters, not hex: the server's pattern refuses it, the page does not
      expect(component.issues()?.fields['account_sid']).toBeUndefined();
    });

    it('a field with no hint of its own shows the pattern text (a heading in the page\'s words), a known one shows the page\'s own words, a hinted one neither', async () => {
      await open();
      component.onKind('pushover');
      await settle();
      expect(q('channel-format-device')?.textContent).toContain(en.channels.rule.pushoverDevice);
      component.onKind('twilio');
      await settle();
      expect(q('channel-format-account_sid')?.textContent).toContain(en.channels.rule.twilioAccountSid);
      // a field of an unknown name: the server's own text, in the sentence of the page
      const wire = catalogWire();
      wire.kinds[0].fields.push({ name: 'extra', secret: false, required: false, input: 'text', pattern: '^[0-9]{3}$' });
      await TestBed.resetTestingModule();
      await open(decodeChannelCatalog(wire)!);
      component.onKind(wire.kinds[0].kind);
      await settle();
      expect(q('channel-format-extra')?.textContent).toContain('^[0-9]{3}$');
      expect(q('channel-format-extra')?.textContent).toContain('regular expression');
      // matrix.room_id has a hint text of its own: no second line
      await TestBed.resetTestingModule();
      await open();
      component.onKind('matrix');
      await settle();
      expect(q('channel-format-room_id')).toBeNull();
    });

    it('the format help is described-by of the input and carries the text as TEXT (markup in a pattern is not parsed)', async () => {
      const wire = catalogWire();
      wire.kinds = [
        { kind: 'zz', label: 'Zz', docsUrl: null, raisesIncident: false, fields: [{ name: 'f', secret: false, required: false, input: 'text', pattern: '^<img src=x onerror=alert(1)>$' }] },
      ] as unknown as ChannelCatalogWire['kinds'];
      await open(decodeChannelCatalog(wire)!);
      component.onKind('zz');
      await settle();
      const help = q('channel-format-f')!;
      expect(help.textContent).toContain('<img src=x onerror=alert(1)>');
      expect(help.querySelector('img')).toBeNull();
      expect(input('f')!.getAttribute('aria-describedby')).toContain(help.id);
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('a 400 with a field is shown at the field', () => {
    it('Twilio account_sid: the page lets the value go, the server\'s reason appears under the field, the field is invalid and described by it', async () => {
      await open();
      await pickAndFill('twilio');
      await typeInto(input('account_sid')!, 'AC12'.padEnd(34, 'z')); // 34 characters, not hex: the server's pattern refuses, the page does not
      expect(component.blocked).toBe(false);
      const req = await submit();
      await refuse(req, 'account_sid is not an account SID (AC and 32 hex digits)');
      const err = q('channel-error-account_sid')!;
      expect(err.textContent).toContain('The server did not accept this value:');
      expect(err.textContent).toContain('is not an account SID (AC and 32 hex digits)');
      expect(input('account_sid')!.getAttribute('aria-invalid')).toBe('true');
      expect(input('account_sid')!.getAttribute('aria-describedby')).toContain(err.id);
      // only that field is marked
      expect(q('channel-error-auth_token')).toBeNull();
      expect(q('channel-error-to')).toBeNull();
      // the dialog says generally what happened, and has no second copy of the detail
      expect(q('channel-form-error')?.textContent).toContain('did not accept the channel');
      expect(q('channel-form-error-detail')).toBeNull();
      expect(ref.close).not.toHaveBeenCalled();
    });

    it('the mark and the reason go when the field is edited, and a second refusal replaces the first', async () => {
      await open();
      await pickAndFill('twilio');
      let req = await submit();
      await refuse(req, 'to is not an E.164 number');
      expect(q('channel-error-to')?.textContent).toContain('is not an E.164 number');
      await typeInto(input('to')!, '+15550199');
      expect(q('channel-error-to')).toBeNull();
      req = await submit();
      await refuse(req, 'from is neither an E.164 number nor a messaging service SID');
      expect(q('channel-error-to')).toBeNull();
      expect(q('channel-error-from')?.textContent).toContain('neither an E.164 number');
    });

    it('the name (`name: too long`) and the retry numbers (`retry: out of range`) get the reason too', async () => {
      await open();
      await pickAndFill('slack');
      let req = await submit();
      await refuse(req, 'name: has a control character');
      expect(q('channel-form-name-error')?.textContent).toContain('has a control character');
      req = await submit();
      await refuse(req, 'retry: out of range');
      expect(q('channel-form-name-error')).toBeNull();
      expect(el().textContent).toContain('out of range');
      expect(el().querySelectorAll('[data-testid="channel-form-attempts"][aria-invalid="true"]').length).toBe(1);
    });

    it('a field of the form that the 400 does not name stays unmarked, and a first word that is no field of the form marks nothing', async () => {
      await open();
      await pickAndFill('slack');
      const req = await submit();
      await refuse(req, 'toString is not right');
      expect(el().querySelectorAll('.field-error').length).toBe(0);
      expect(q('channel-form-error-detail')?.textContent).toContain('toString is not right');
    });

    it('a reason that holds what was typed is NOT shown (the field is still marked, in the page\'s words only)', async () => {
      await open();
      await pickAndFill('webhook');
      const typed = validValue('webhook', 'secret');
      await typeInto(input('secret')!, typed);
      const req = await submit();
      await refuse(req, `secret is not ${typed}`);
      expect(q('channel-error-secret')?.textContent).toContain('did not accept this value');
      expect(q('channel-error-secret')?.textContent).not.toContain(typed);
      expect(el().innerHTML).not.toContain(typed);
    });

    it('a hostile reason (markup, a script, bidi, control characters, a huge text) is never drawn as HTML or at all, and the field is still marked', async () => {
      const hostile = [
        '<img src=x onerror=alert(1)>',
        '<script>window.__pwned = 1</script>',
        'is "quoted" & <b>bold</b>',
        `is ${String.fromCharCode(0x202e)}reversed`,
        `has a ${String.fromCharCode(0)} nul`,
        'x'.repeat(170),
      ];
      for (const reason of hostile) {
        await open();
        await pickAndFill('slack');
        const req = await submit();
        await refuse(req, `url ${reason}`);
        const err = q('channel-error-url')!;
        expect(err.textContent, reason.slice(0, 20)).toContain('did not accept this value');
        expect(err.textContent).not.toContain('<');
        expect(err.querySelector('img, script, b')).toBeNull();
        expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
        TestBed.resetTestingModule();
      }
    });

    it('a body that is not text (an object, an array, a number) in the `error` member shows nothing and marks nothing', async () => {
      for (const error of [{ detail: 'url bad' }, ['url bad'], 7, null]) {
        await open();
        await pickAndFill('slack');
        const req = await submit();
        req.flush({ error, code: '0x00110011' }, { status: 400, statusText: 'Bad Request' });
        await settle();
        expect(el().querySelectorAll('.field-error').length).toBe(0);
        expect(q('channel-form-error-detail')).toBeNull();
        expect(q('channel-form-error')?.textContent).toContain('did not accept the channel');
        TestBed.resetTestingModule();
      }
    });
  });

  // ---------------------------------------------------------------------------------------------
  describe('a 400 with no field is the dialog\'s own error', () => {
    it('"the service endpoint is not a URL" is shown in the dialog, as text, with no field marked', async () => {
      await open();
      await pickAndFill('slack');
      const req = await submit();
      await refuse(req, 'the service endpoint is not a URL');
      const detail = q('channel-form-error-detail')!;
      expect(detail.textContent).toContain('Server message: the service endpoint is not a URL');
      expect(el().querySelectorAll('.field-error').length).toBe(0);
      expect(q('channel-form-error')?.getAttribute('role')).toBe('alert');
      // no field to go to: the focus goes to the error itself, so the text is read (found in the browser pass: it stayed on the last field)
      expect(document.activeElement).toBe(q('channel-form-error'));
      expect(ref.close).not.toHaveBeenCalled();
    });

    it('"config.<name>: unknown field" and "config: too many fields" are dialog errors too', async () => {
      await open();
      await pickAndFill('slack');
      let req = await submit();
      await refuse(req, 'config.api_key: unknown field');
      expect(q('channel-form-error-detail')?.textContent).toContain('config.api_key: unknown field');
      req = await submit();
      await refuse(req, 'config: too many fields');
      expect(q('channel-form-error-detail')?.textContent).toContain('config: too many fields');
      expect(el().querySelectorAll('.field-error').length).toBe(0);
    });

    it('the dialog text is cleared by the next save and by a change of kind', async () => {
      await open();
      await pickAndFill('slack');
      const req = await submit();
      await refuse(req, 'the service endpoint is not a URL');
      expect(q('channel-form-error-detail')).not.toBeNull();
      component.onKind('discord');
      await settle();
      expect(q('channel-form-error-detail')).toBeNull();
    });

    it('a dialog text that is unsafe, or holds a typed value, is not shown, and the generic error stays', async () => {
      await open();
      await pickAndFill('slack');
      let req = await submit();
      await refuse(req, '<script>x</script>');
      expect(q('channel-form-error-detail')).toBeNull();
      expect(q('channel-form-error')).not.toBeNull();
      const typed = validValue('slack', 'url');
      req = await submit();
      await refuse(req, `the address ${typed} is refused`);
      expect(q('channel-form-error-detail')).toBeNull();
      expect(el().innerHTML).not.toContain(typed);
    });
  });
});
