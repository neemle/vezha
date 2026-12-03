import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { NZ_MODAL_DATA, NzModalRef } from 'ng-zorro-antd/modal';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { ChannelFormComponent, ChannelFormData } from './channel-form.component';
import { ChannelCatalogWire } from '../../core/models/notification-channel.model';
import { decodeChannelCatalog } from '../../core/models/channel-kind-catalog';
import { catalogWire } from './testing/channel-fixtures.testing';
import en from '../../../../public/assets/i18n/en.json';

/**
 * VEZHA-208 S7c-3 QA: N-4 (the ids of the controls generated from the catalog) attacked with a catalog whose fields are
 * named like the dialog's own controls, and the Cancel button during a save read through the accessibility attributes.
 */
describe('ChannelFormComponent: ids and the saving state (VEZHA-208 S7c-3 QA)', () => {
  let fixture: ComponentFixture<ChannelFormComponent>;
  let component: ChannelFormComponent;
  let ref: { close: ReturnType<typeof vi.fn> };

  /** A catalog with ONE kind whose fields carry the names the dialog's own controls use (and the prefix `f`). */
  function collidingCatalog(): ReturnType<typeof decodeChannelCatalog> {
    const wire = catalogWire();
    const names = ['kind', 'enabled', 'name', 'displayname', 'f', 'f_kind', 'severity', 'min_severity', 'max_attempts', 'backoff_seconds', 'retry', 'hint', 'err', 'x_hint', 'x_err', 'x'];
    wire.kinds = [
      {
        kind: 'zz',
        label: 'Zz',
        docsUrl: null,
        raisesIncident: false,
        fields: names.map((name, i) => ({
          name,
          secret: i % 5 === 0,
          required: i % 2 === 0,
          input: 'text',
          // S7c-5: a pattern is text the field shows as help (its own `-format` id, described-by); the error ids come from the
          // server's refusal, set below
          pattern: '^[0-9]{1,3}$',
        })),
      },
    ] as unknown as ChannelCatalogWire['kinds'];
    return decodeChannelCatalog(wire);
  }

  async function open(): Promise<void> {
    ref = { close: vi.fn() };
    const data: ChannelFormData = { clusterId: 'cluster-1', channel: null, catalog: collidingCatalog()! };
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

  afterEach(() => TestBed.resetTestingModule());

  it('the catalog under test decodes with all 16 fields (nothing was dropped, so the collision is really in the page)', () => {
    const catalog = collidingCatalog();
    expect(catalog?.kinds[0].fields.map((f) => f.name).length).toBe(16);
  });

  it('with fields named kind, enabled, name, f and the rest, every id of the dialog is unique, and every label and described-by points at an element that exists', async () => {
    await open();
    component.onKind('zz');
    await settle();
    // touch every field, and let the server refuse every one of them (a 400 that names them), so each shows its error and is described by it
    for (const input of Array.from(el().querySelectorAll<HTMLInputElement>('input.text-input[type="text"], input.text-input[type="password"]'))) {
      input.value = 'zzzz';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      input.dispatchEvent(new Event('blur', { bubbles: true }));
    }
    component.serverFields.set(new Map(collidingCatalog()!.kinds[0].fields.map((f): [string, string | null] => [f.name, 'is not right'])));
    await settle();
    expect(el().querySelectorAll('[id$="-err"]').length, 'the server errors are drawn, each with an id').toBeGreaterThan(10);
    expect(el().querySelectorAll('[id$="-format"]').length, 'and the pattern help, each with an id').toBe(16);
    const ids = Array.from(el().querySelectorAll('[id]')).map((e) => e.id);
    expect(ids.length).toBeGreaterThan(30);
    const duplicates = ids.filter((id, i) => ids.indexOf(id) !== i);
    expect(duplicates).toEqual([]);
    const missing: string[] = [];
    for (const label of Array.from(el().querySelectorAll('label[for]'))) {
      if (!ids.includes(label.getAttribute('for')!)) missing.push(`label for=${label.getAttribute('for')}`);
    }
    for (const described of Array.from(el().querySelectorAll('[aria-describedby]'))) {
      for (const token of described.getAttribute('aria-describedby')!.split(' ')) {
        if (!ids.includes(token)) missing.push(`aria-describedby=${token}`);
      }
    }
    expect(missing).toEqual([]);
    // the dialog's own controls keep their prefix and the generated ones have theirs
    for (const name of ['kind', 'enabled']) {
      expect(ids.filter((id) => id === component.id(name)).length, `own ${name}`).toBe(1);
      expect(ids.filter((id) => id === component.fid(name)).length, `generated ${name}`).toBe(1);
    }
  });

  it('the generated and the own id of one name differ only by the prefix, and no generated id can equal an own id (own names have no `f-` start)', async () => {
    await open();
    for (const own of ['kind', 'displayName', 'displayName-err', 'enabled', 'minSeverity', 'maxAttempts', 'maxAttempts-err', 'backoffSeconds', 'backoffSeconds-err']) {
      expect(component.id(own).startsWith(component.id('f-'))).toBe(false);
    }
    for (const name of ['kind', 'enabled', 'f', 'x_hint']) expect(component.fid(name)).not.toBe(component.id(name));
  });

  it('two dialogs open at once (two instances of the form) have disjoint ids', async () => {
    await open();
    component.onKind('zz');
    await settle();
    const first = Array.from(el().querySelectorAll('[id]')).map((e) => e.id);
    const second = TestBed.createComponent(ChannelFormComponent);
    second.componentInstance.onKind('zz');
    second.detectChanges();
    await second.whenStable();
    second.detectChanges();
    const other = Array.from((second.nativeElement as HTMLElement).querySelectorAll('[id]')).map((e) => e.id);
    expect(other.length).toBeGreaterThan(10);
    expect(first.filter((id) => other.includes(id))).toEqual([]);
  });
});
