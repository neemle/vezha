import {
  Component,
  ElementRef,
  OnDestroy,
  computed,
  inject,
  signal,
} from '@angular/core';
import { FormsModule } from '@angular/forms';
import { NZ_MODAL_DATA, NzModalRef } from 'ng-zorro-antd/modal';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzSelectModule } from 'ng-zorro-antd/select';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { ClusterChannelService } from '../../core/api/cluster-channel.service';
import {
  CHANNEL_SEVERITY_LABEL_KEYS,
  ChannelCatalog,
  ChannelFieldSpec,
  ChannelKindSpec,
  FieldIssue,
  fieldHintKey,
  fieldLabelKey,
  fieldMaxLength,
  findKind,
  kindHelpKey,
} from '../../core/models/channel-kind-catalog';
import { ChannelMinSeverity, ClusterChannel } from '../../core/models/notification-channel.model';
import {
  ChannelFormValues,
  SecretMode,
  buildCreateDto,
  buildUpdateDto,
  initialFormValues,
  mustRetype,
  validateForm,
} from '../../core/utils/channel-form';
import { ChannelErrorInfo, classifyChannelError } from '../../core/utils/channel-errors';

/** What the page hands the dialog (`nzData`). */
export interface ChannelFormData {
  clusterId: string;
  /** The channel to edit; null to create. */
  channel: ClusterChannel | null;
  /** The server's catalog (kinds, fields, limits, whether secrets can be stored), read by the page. */
  catalog: ChannelCatalog;
  /**
   * Called when a save was refused because the server holds no secret key (503 `0x00110017`), so the
   * page can raise its own administrator notice (a rolling restart can make that answer appear after
   * the catalog said the key was there).
   */
  onCipherMissing?: () => void;
  /**
   * Called when the dialog is left while its SAVE has no answer (S7c-4, QA3-7: allowed after `SAVE_STALL_MS`, or forced
   * by a navigation): the channel may or may not exist, and the page says so and asks for a Refresh.
   */
  onSaveUnknown?: () => void;
  /** Called with the saved channel when the answer of a save arrives AFTER the dialog was left (`onSaveUnknown` was called). */
  onSavedAfterLeaving?: (saved: ClusterChannel) => void;
}

/**
 * How long (ms) a save or a reload may have no answer before the dialog may be closed anyway (QA3-7). Until then the
 * dialog cannot be closed (QA-8: a closed dialog would hide a channel that is being created); after it a hung request
 * must not trap the user.
 */
export const SAVE_STALL_MS = 30_000;

let nextFormId = 0;

/**
 * VEZHA-208 S7c: the create / edit dialog of a cluster notification channel. The fields are
 * GENERATED from the `CHANNEL_KINDS` catalog; nothing about a kind is written here.
 *
 * Secrets: no secret value the server holds ever reaches this component (the API redacts them).
 * A stored secret is shown as a masked "unchanged" row; to change it the user types a new value in a
 * password input (`autocomplete="off"`, no spellcheck); changing the destination of a channel that
 * keeps a stored secret makes the user type that secret again and blocks the save until it is
 * typed, with the reason in words (the server refuses the combination). What the user types lives
 * in one signal and is wiped when the dialog is saved, cancelled or destroyed. Nothing is logged,
 * stored in browser storage, put in a URL or in a toast.
 *
 * The server is the authority: a 400 is mapped onto the field whose NAME the detail starts with,
 * and the page says its own words (never the server's text, never a value).
 */
@Component({
  selector: 'app-channel-form',
  standalone: true,
  imports: [FormsModule, NzButtonModule, NzIconModule, NzSelectModule, TranslateModule],
  templateUrl: './channel-form.component.html',
  styleUrl: './channel-form.component.scss',
})
export class ChannelFormComponent implements OnDestroy {
  private readonly api = inject(ClusterChannelService);
  private readonly ref = inject(NzModalRef, { optional: true });
  private readonly data = inject<ChannelFormData>(NZ_MODAL_DATA);
  private readonly translate = inject(TranslateService);
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);

  readonly uid = `chf-${nextFormId++}`;
  readonly clusterId = this.data.clusterId;
  /** The channel as last read; replaced by a reload after a version conflict. */
  readonly existing = signal<ClusterChannel | null>(this.data.channel);
  readonly creating = this.data.channel === null;

  readonly catalog = this.data.catalog;
  readonly kinds = this.catalog.kinds;
  readonly limits = this.catalog.limits;
  readonly severities = this.limits.minSeverities;
  readonly severityKeys = CHANNEL_SEVERITY_LABEL_KEYS;
  readonly retryLimits = this.limits;
  readonly nameMax = this.limits.nameMaxLength;
  /** False: the server holds no secret key; the dialog says so before anything is typed. */
  readonly secretStorageAvailable = this.catalog.secretStorageAvailable;

  readonly kindId = signal<string>(this.data.channel?.kind ?? '');
  readonly kind = computed<ChannelKindSpec | null>(() => findKind(this.catalog, this.kindId()));
  /** An existing channel of a kind this version of the page does not know. */
  readonly unsupportedKind = computed(() => !this.creating && this.kind() === null);

  readonly form = signal<ChannelFormValues | null>(this.startValues());
  readonly saving = signal(false);
  /** A save (or a reload) has had no answer for `SAVE_STALL_MS`: the dialog may be closed now (QA3-7). */
  readonly stalled = signal(false);
  /** The dialog may be closed: nothing is in flight, or what is in flight has waited too long. */
  readonly mayClose = computed(() => !this.saving() || this.stalled());
  private busy: 'save' | 'reload' | null = null;
  /** The page was told that the result of the save is unknown (once). */
  private reported = false;
  private stallTimer: ReturnType<typeof setTimeout> | null = null;
  readonly attempted = signal(false);
  private readonly touched = signal<ReadonlySet<string>>(new Set());
  readonly error = signal<ChannelErrorInfo | null>(null);
  /** Fields the server's 400 named. */
  readonly serverFields = signal<ReadonlySet<string>>(new Set());
  readonly retryWaitSeconds = signal<number | null>(null);

  readonly issues = computed(() => {
    const kind = this.kind();
    const form = this.form();
    return kind && form ? validateForm(kind, this.existing(), form, this.limits) : null;
  });

  /** Labels (translated) of the kept secrets that must be typed again. */
  readonly retypeLabels = computed(() => {
    const issues = this.issues();
    return issues ? issues.retype.map((f) => this.fieldLabel(f)).join(', ') : '';
  });

  /** The summary of what blocks the save, shown after a first try. */
  readonly summaryVisible = computed(() => this.attempted() && (this.issues()?.blocking ?? false));

  ngOnDestroy(): void {
    this.abandon(); // a navigation took the dialog while a save had no answer
    this.stopWaiting();
    this.wipe();
  }

  /**
   * The dialog is being left. When a SAVE has no answer yet (the user waited out the stall, or a navigation took the
   * dialog) the channel may or may not exist, which only the page can say: it is told once, AT THE MOMENT OF LEAVING, not
   * when the dialog is destroyed after its leave animation (the answer can arrive in between, find no dialog and leave
   * the page with neither the channel nor the notice: seen in the browser pass).
   */
  abandon(): void {
    if (this.reported || !this.saving() || this.busy !== 'save') return;
    this.reported = true;
    this.data.onSaveUnknown?.();
  }

  /** A save or a reload goes out: the dialog is busy, and after `SAVE_STALL_MS` without an answer it may be closed. */
  private startWaiting(kind: 'save' | 'reload'): void {
    this.busy = kind;
    this.saving.set(true);
    this.stalled.set(false);
    if (this.stallTimer !== null) clearTimeout(this.stallTimer);
    this.stallTimer = setTimeout(() => this.stalled.set(true), SAVE_STALL_MS);
  }

  /** The answer came (or the request failed). */
  private stopWaiting(): void {
    this.busy = null;
    this.saving.set(false);
    this.stalled.set(false);
    if (this.stallTimer !== null) clearTimeout(this.stallTimer);
    this.stallTimer = null;
  }

  private startValues(): ChannelFormValues | null {
    const kind = findKind(this.catalog, this.data.channel?.kind ?? '');
    return kind ? initialFormValues(kind, this.data.channel, this.limits) : null;
  }

  // ---- ids and labels ----

  /** The dialog's own controls (kind, name, enabled, severity, retry). */
  id(name: string): string {
    return `${this.uid}-${name}`;
  }

  /**
   * The controls GENERATED from the catalog's fields: a separate prefix, so a field the server names `kind` or `enabled`
   * cannot share a DOM id with the dialog's own control of that name (S7c-2 QA N-4: two elements with one id, and a label
   * that names the wrong one).
   */
  fid(name: string): string {
    return `${this.uid}-f-${name}`;
  }

  /** The label of a field: its text in en.json, or its name for a field of a newer server the page has no text for. */
  fieldLabel(field: ChannelFieldSpec): string {
    const key = fieldLabelKey(field);
    const text: unknown = this.translate.instant(key);
    return typeof text === 'string' && text !== key ? text : field.name;
  }

  hintKey(field: ChannelFieldSpec): string | null {
    const kind = this.kind();
    return kind ? fieldHintKey(kind, field) : null;
  }

  helpKey(kind: ChannelKindSpec): string | null {
    return kindHelpKey(kind);
  }

  maxLength(field: ChannelFieldSpec): number | null {
    return fieldMaxLength(field);
  }

  describedBy(field: ChannelFieldSpec): string | null {
    const ids: string[] = [];
    if (this.hintKey(field)) ids.push(this.fid(`${field.name}-hint`));
    if (this.fieldIssue(field)) ids.push(this.fid(`${field.name}-err`));
    return ids.length > 0 ? ids.join(' ') : null;
  }

  // ---- state of the fields ----

  value(name: string): string {
    return this.form()?.values[name] ?? '';
  }

  mode(field: ChannelFieldSpec): SecretMode {
    return this.form()?.secretModes[field.name] ?? 'unset';
  }

  /** True when this kept secret must be typed again because the destination changed. */
  retypeNeeded(field: ChannelFieldSpec): boolean {
    const kind = this.kind();
    const form = this.form();
    if (!kind || !form) return false;
    return mustRetype(kind, this.existing(), form).some((f) => f.name === field.name);
  }

  /** Whether the secret row shows the masked "unchanged" state (and not an input). */
  showKept(field: ChannelFieldSpec): boolean {
    return field.secret && this.mode(field) === 'kept' && !this.retypeNeeded(field);
  }

  showCleared(field: ChannelFieldSpec): boolean {
    return field.secret && this.mode(field) === 'cleared';
  }

  /** The issue to SHOW for a field: after a touch or a first save try, or from the server. */
  fieldIssue(field: ChannelFieldSpec): FieldIssue | null {
    const shown = this.attempted() || this.touched().has(field.name);
    const found = this.issues()?.fields[field.name] ?? null;
    if (found && (shown || (field.secret && this.retypeNeeded(field)))) return found;
    if (this.serverFields().has(field.name)) return { key: 'channels.error.fieldRejected' };
    return null;
  }

  issueText(issue: FieldIssue | null): string {
    return issue ? this.translate.instant(issue.key, issue.params) : '';
  }

  get nameIssue(): FieldIssue | null {
    const found = this.issues()?.displayName ?? null;
    if (found) return found;
    return this.serverFields().has('displayName') ? { key: 'channels.error.fieldRejected' } : null;
  }

  get atMostOneIssue(): FieldIssue | null {
    const issue = this.issues()?.atMostOne ?? null;
    return issue && (this.attempted() || this.anyTouched(this.kind()?.atMostOneOf ?? [])) ? issue : null;
  }

  private anyTouched(names: readonly string[]): boolean {
    return names.some((n) => this.touched().has(n));
  }

  retryIssue(which: 'maxAttempts' | 'backoffSeconds'): FieldIssue | null {
    const found = this.issues()?.[which] ?? null;
    if (found && (this.attempted() || this.touched().has(which))) return found;
    return this.serverFields().has('retry') ? { key: 'channels.error.fieldRejected' } : null;
  }

  // ---- edits ----

  onKind(id: string | null): void {
    const kind = findKind(this.catalog, id ?? '');
    this.wipe();
    this.kindId.set(kind ? kind.kind : '');
    this.form.set(kind ? initialFormValues(kind, null, this.limits) : null);
    this.touched.set(new Set());
    this.attempted.set(false);
    this.error.set(null);
    this.serverFields.set(new Set());
  }

  private patch(change: Partial<ChannelFormValues>): void {
    this.form.update((f) => (f ? { ...f, ...change } : f));
  }

  touch(name: string): void {
    this.touched.update((s) => new Set(s).add(name));
  }

  setValue(field: ChannelFieldSpec, text: string): void {
    this.form.update((f) => {
      if (!f) return f;
      const next: ChannelFormValues = { ...f, values: { ...f.values, [field.name]: text } };
      // typing into a secret that was kept (the retype case) replaces it
      if (field.secret && f.secretModes[field.name] === 'kept') {
        next.secretModes = { ...f.secretModes, [field.name]: 'replace' };
      }
      return next;
    });
    this.serverFields.update((s) => {
      if (!s.has(field.name)) return s;
      const next = new Set(s);
      next.delete(field.name);
      return next;
    });
  }

  onInput(field: ChannelFieldSpec, event: Event): void {
    this.setValue(field, (event.target as HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement).value);
  }

  setSecretMode(field: ChannelFieldSpec, mode: SecretMode): void {
    this.form.update((f) => {
      if (!f) return f;
      return {
        ...f,
        values: { ...f.values, [field.name]: '' },
        secretModes: { ...f.secretModes, [field.name]: mode },
      };
    });
    if (mode === 'replace') this.focusSoon(field.name);
  }

  setDisplayName(event: Event): void {
    this.patch({ displayName: (event.target as HTMLInputElement).value });
    this.removeServerField('displayName');
  }

  setEnabled(event: Event): void {
    this.patch({ enabled: (event.target as HTMLInputElement).checked });
  }

  setSeverity(value: ChannelMinSeverity | null): void {
    if (value) this.patch({ minSeverity: value });
  }

  setRetry(which: 'maxAttempts' | 'backoffSeconds', event: Event): void {
    const raw = (event.target as HTMLInputElement).value.trim();
    this.patch({ [which]: raw === '' ? null : Number(raw) } as Partial<ChannelFormValues>);
    this.removeServerField('retry');
  }

  private removeServerField(name: string): void {
    this.serverFields.update((s) => {
      if (!s.has(name)) return s;
      const next = new Set(s);
      next.delete(name);
      return next;
    });
  }

  // ---- focus ----

  private focusSoon(name: string): void {
    setTimeout(() => this.host.nativeElement.querySelector<HTMLElement>(`#${this.fid(name)}`)?.focus(), 0);
  }

  private focusFirstProblem(): void {
    setTimeout(() => {
      const root = this.host.nativeElement;
      const target =
        root.querySelector<HTMLElement>('[aria-invalid="true"]') ??
        root.querySelector<HTMLElement>('[data-testid="channel-form-summary"]');
      target?.focus();
    }, 0);
  }

  // ---- save ----

  cancel(): void {
    // QA-8: not while a save is in flight (the page's nzOnCancel refuses Esc and the close button the same way): the
    // channel is being created, and a closed dialog would hide it from the list. After the stall (QA3-7) it may be closed:
    // the page is then told that the result of the save is unknown.
    if (!this.mayClose()) return;
    this.abandon();
    this.wipe();
    this.ref?.close(null);
  }

  /** Whether a save may be sent; the same checks as the submit, for tests and the button. */
  get blocked(): boolean {
    return this.issues()?.blocking ?? true;
  }

  submit(event?: Event): void {
    event?.preventDefault();
    if (this.saving()) return;
    const kind = this.kind();
    const form = this.form();
    if (!kind || !form) {
      this.attempted.set(true);
      return;
    }
    this.error.set(null);
    this.attempted.set(true);
    if (validateForm(kind, this.existing(), form, this.limits).blocking) {
      this.focusFirstProblem();
      return;
    }
    const existing = this.existing();
    this.startWaiting('save');
    const call =
      existing === null
        ? this.api.create(this.clusterId, buildCreateDto(kind, form, this.limits))
        : this.api.update(this.clusterId, existing.id, buildUpdateDto(kind, existing, form, this.limits));
    call.subscribe({
      next: (saved) => {
        const leftAlready = this.reported;
        this.stopWaiting();
        this.wipe();
        // a dialog that was left while this save had no answer is closing or gone: the page learns the result directly
        if (leftAlready) this.data.onSavedAfterLeaving?.(saved);
        else this.ref?.close(saved);
      },
      error: (err: unknown) => this.onSaveError(err, kind),
    });
  }

  private onSaveError(err: unknown, kind: ChannelKindSpec): void {
    this.stopWaiting();
    const names = kind.fields.map((f) => f.name);
    const info = classifyChannelError(err, names);
    this.error.set(info);
    if (info.kind === 'cipherNotConfigured') this.data.onCipherMissing?.();
    this.retryWaitSeconds.set(info.retryAfterSeconds);
    this.serverFields.set(new Set(info.fields.filter((f) => f !== 'config')));
    if (info.retypeFields.length > 0) {
      // the server found a destination change the page did not: make those secrets typed again
      this.form.update((f) => {
        if (!f) return f;
        const modes = { ...f.secretModes };
        const values = { ...f.values };
        for (const name of info.retypeFields) {
          if (modes[name] === 'kept') {
            modes[name] = 'replace';
            values[name] = '';
          }
        }
        return { ...f, secretModes: modes, values };
      });
    }
    this.focusFirstProblem();
  }

  /** After a version conflict: read the channel again and start the form over from it. */
  reload(): void {
    const existing = this.existing();
    if (existing === null) return;
    this.startWaiting('reload');
    this.api.get(this.clusterId, existing.id).subscribe({
      next: (fresh) => {
        this.stopWaiting();
        const kind = findKind(this.catalog, fresh.kind);
        this.wipe();
        this.existing.set(fresh);
        this.kindId.set(fresh.kind);
        this.form.set(kind ? initialFormValues(kind, fresh, this.limits) : null);
        this.touched.set(new Set());
        this.attempted.set(false);
        this.error.set(null);
        this.serverFields.set(new Set());
      },
      error: (err: unknown) => {
        this.stopWaiting();
        this.error.set(classifyChannelError(err, this.kind()?.fields.map((f) => f.name) ?? []));
      },
    });
  }

  /** Forgets every typed secret. */
  private wipe(): void {
    this.form.update((f) => {
      if (!f) return f;
      const values = { ...f.values };
      for (const field of this.kind()?.fields ?? []) {
        if (field.secret) values[field.name] = '';
      }
      return { ...f, values };
    });
  }

}
