import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, TestRequest, provideHttpClientTesting } from '@angular/common/http/testing';
import { NZ_MODAL_DATA, NzModalRef } from 'ng-zorro-antd/modal';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { ChannelFormComponent, ChannelFormData } from './channel-form.component';
import { TEST_CATALOG, catalogKind, requiredValues } from './testing/channel-fixtures.testing';
import en from '../../../../public/assets/i18n/en.json';

/**
 * VEZHA-208 S7c-5 QA (independent review): the server's reason of a 400 through the REAL form, the real translate service
 * and the real en.json, in the DOM. What the screen decoder cannot show: how the page puts the text on the screen
 * (interpolation characters, markup characters), and where a typed secret may or may not end up (the DOM, the signals of the
 * form, browser storage).
 *
 * The case marked `it.fails` is a finding (QA5-1, at the DOM level): proved by turning it into `it`.
 *
 * No module is mocked and no `isolate` setting is touched. The file holds no raw non-ASCII character and no escape
 * sequence for one.
 */
describe('QA5: the server reason of a 400 in the form (DOM, state, storage)', { timeout: 60_000 }, () => {
  const CLUSTER = 'cluster-1';
  const BASE = `/api/clusters/${CLUSTER}/notification-channels`;
  let fixture: ComponentFixture<ChannelFormComponent>;
  let component: ChannelFormComponent;
  let http: HttpTestingController;

  async function open(): Promise<void> {
    const ref = { close: vi.fn() };
    const data: ChannelFormData = { clusterId: CLUSTER, channel: null, catalog: TEST_CATALOG };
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

  async function pickAndFill(kindId: string, overrides: Record<string, string> = {}): Promise<void> {
    component.onKind(kindId);
    await settle();
    const kind = catalogKind(kindId)!;
    for (const [name, value] of Object.entries({ ...requiredValues(kind), ...overrides })) {
      const target = input(name);
      if (target) await typeInto(target, value);
    }
  }

  const submit = async (): Promise<TestRequest> => {
    (el().querySelector('form') as HTMLFormElement).dispatchEvent(new Event('submit', { cancelable: true }));
    await settle();
    return http.expectOne({ method: 'POST', url: BASE });
  };

  const refuse = async (req: TestRequest, detail: string): Promise<void> => {
    req.flush({ error: `invalid notification channel: ${detail}`, code: '0x00110011' }, { status: 400, statusText: 'Bad Request' });
    await settle();
  };

  const PAGE_WORDS = 'The server did not accept this value: ';

  afterEach(() => {
    http?.match(() => true);
    TestBed.resetTestingModule();
    try {
      localStorage.clear();
      sessionStorage.clear();
    } catch {
      // storage is not available: nothing to clear
    }
  });

  it('interpolation, format and replacement characters in a reason are drawn literally, once, as text', async () => {
    const reasons = ['{{ 1 + 1 }}', '{{constructor.constructor}}', '{{ reason }}', '{{reason}}{{reason}}', '$1 $$ $0 $\'', '%s %d %1$s', '{0} {name}', '[object Object] undefined null NaN', '__proto__ constructor', '\'single\' and (parens) / slashes ~ ^ |'];
    for (const reason of reasons) {
      await open();
      await pickAndFill('slack');
      const req = await submit();
      await refuse(req, `url ${reason}`);
      const err = q('channel-error-url')!;
      expect(err, reason).not.toBeNull();
      expect(err.textContent!.trim(), reason).toBe(PAGE_WORDS + reason);
      expect(err.children.length, reason).toBe(0);
      TestBed.resetTestingModule();
    }
  });

  it('the dialog text (a 400 that names no field) is drawn literally too, and the field-less text is never copied to a field', async () => {
    await open();
    await pickAndFill('slack');
    const req = await submit();
    await refuse(req, 'the {{service}} endpoint is $& not a URL');
    // `&` is refused: the whole text is dropped, the generic message stays
    expect(q('channel-form-error-detail')).toBeNull();
    const again = await submit();
    await refuse(again, 'the {{service}} endpoint $1 is not a URL');
    expect(q('channel-form-error-detail')!.textContent!.trim()).toBe('Server message: the {{service}} endpoint $1 is not a URL');
    expect(el().querySelectorAll('.field-error').length).toBe(0);
  });

  it('a typed secret never reaches the DOM (other than its own password input), the signals of the form or browser storage, whatever the server echoes', async () => {
    const SECRET = 'S3cr3t-QA5-canary-0123456789';
    const URL_VALUE = 'https://hooks.example.org/qa5/path';
    const NAME = '  Name QA5 canary  '; // typed with white space around it: the form hands the guard the trimmed value
    const echoes = [
      `secret is not ${SECRET}`,
      `url is not ${URL_VALUE}`,
      `url: ${SECRET.toUpperCase()}`,
      `secret ${SECRET} and url ${URL_VALUE}`,
      `the name ${NAME.trim().toLowerCase()} is refused`,
    ];
    for (const echo of echoes) {
      await open();
      await pickAndFill('webhook', { url: URL_VALUE, secret: SECRET });
      await typeInto(el().querySelector<HTMLInputElement>('#' + component.id('displayName'))!, NAME);
      const req = await submit();
      await refuse(req, echo);
      const dom = el().innerHTML + (el().textContent ?? '');
      // the secret lives in the value PROPERTY of its password input only: not in an attribute, not in the text
      expect(dom, echo).not.toContain(SECRET);
      expect(dom.toLowerCase(), echo).not.toContain(SECRET.toLowerCase());
      expect(dom, echo).not.toContain(URL_VALUE);
      expect(dom.toLowerCase(), echo).not.toContain(NAME.trim().toLowerCase());
      const state = JSON.stringify({ error: component.error(), fields: [...component.serverFields()] });
      expect(state, echo).not.toContain(SECRET);
      expect(state.toLowerCase(), echo).not.toContain(SECRET.toLowerCase());
      expect(state, echo).not.toContain(URL_VALUE);
      expect(JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage }), echo).not.toContain('QA5');
      expect(input('secret')!.type).toBe('password');
      TestBed.resetTestingModule();
    }
  });

  it.fails('QA5-1 at the DOM: a reason that echoes the FIRST HALF of a typed secret is drawn (the screen looks for the whole value only)', async () => {
    const SECRET = 'S3cr3t-QA5-canary-0123456789';
    await open();
    await pickAndFill('webhook', { secret: SECRET });
    const req = await submit();
    await refuse(req, `secret is not ${SECRET.slice(0, 18)}`);
    expect(el().textContent ?? '').not.toContain(SECRET.slice(0, 18));
  });

  it('the retype refusal: a name list with hostile names marks only the secrets of the form, the page\'s own note is shown, no server text', async () => {
    await open();
    await pickAndFill('webhook');
    const req = await submit();
    await refuse(req, 'config: the destination changed, enter again: __proto__, constructor, secret, toString, <b>x</b>');
    expect(q('channel-form-error-detail')).toBeNull();
    expect(component.error()!.retypeFields, 'only names that are fields of the form are kept').toEqual(['secret']);
    expect(el().textContent ?? '').not.toContain('__proto__');
    expect(el().textContent ?? '').not.toContain('<b>');
    expect(({} as Record<string, unknown>)['secret']).toBeUndefined();
  });

  it('every refusal of the screen leaves the field marked (aria-invalid, described by its own error) and the focus on it', async () => {
    await open();
    await pickAndFill('slack');
    const req = await submit();
    await refuse(req, 'url is <b>bad</b>');
    const target = input('url')!;
    expect(target.getAttribute('aria-invalid')).toBe('true');
    const err = q('channel-error-url')!;
    expect(target.getAttribute('aria-describedby')).toContain(err.id);
    expect(err.textContent!.trim()).toBe('The server did not accept this value. Check it against the format shown.');
    expect(document.activeElement === target || document.activeElement === document.body).toBe(true);
  });
});
