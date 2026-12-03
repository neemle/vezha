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
  CHANNEL_KINDS,
  CHANNEL_SEVERITY_LABEL_KEYS,
  ChannelFieldSpec,
  ChannelKindSpec,
  FieldIssue,
  channelKind,
  fieldHintKey,
  fieldLabelKey,
  fieldMaxLength,
  kindHelpKey,
} from '../../core/models/channel-kind-catalog';
import {
  CHANNEL_MIN_SEVERITIES,
  CHANNEL_NAME_MAX_CHARS,
  CHANNEL_RETRY_LIMITS,
  ChannelMinSeverity,
  ClusterChannel,
} from '../../core/models/notification-channel.model';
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
}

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

  readonly kinds = CHANNEL_KINDS;
  readonly severities = CHANNEL_MIN_SEVERITIES;
  readonly severityKeys = CHANNEL_SEVERITY_LABEL_KEYS;
  readonly retryLimits = CHANNEL_RETRY_LIMITS;
  readonly nameMax = CHANNEL_NAME_MAX_CHARS;

  readonly kindId = signal<string>(this.data.channel?.kind ?? '');
  readonly kind = computed<ChannelKindSpec | null>(() => channelKind(this.kindId()));
  /** An existing channel of a kind this version of the page does not know. */
  readonly unsupportedKind = computed(() => !this.creating && this.kind() === null);

  readonly form = signal<ChannelFormValues | null>(this.startValues());
  readonly saving = signal(false);
  readonly attempted = signal(false);
  private readonly touched = signal<ReadonlySet<string>>(new Set());
  readonly error = signal<ChannelErrorInfo | null>(null);
  /** Fields the server's 400 named. */
  readonly serverFields = signal<ReadonlySet<string>>(new Set());
  readonly retryWaitSeconds = signal<number | null>(null);

  readonly issues = computed(() => {
    const kind = this.kind();
    const form = this.form();
    return kind && form ? validateForm(kind, this.existing(), form) : null;
  });

  /** Labels (translated) of the kept secrets that must be typed again. */
  readonly retypeLabels = computed(() => {
    const issues = this.issues();
    return issues ? issues.retype.map((f) => this.fieldLabel(f)).join(', ') : '';
  });

  /** The summary of what blocks the save, shown after a first try. */
  readonly summaryVisible = computed(() => this.attempted() && (this.issues()?.blocking ?? false));

  ngOnDestroy(): void {
    this.wipe();
  }

  private startValues(): ChannelFormValues | null {
    const kind = channelKind(this.data.channel?.kind ?? '');
    return kind ? initialFormValues(kind, this.data.channel) : null;
  }

  // ---- ids and labels ----

  id(name: string): string {
    return `${this.uid}-${name}`;
  }

  fieldLabel(field: ChannelFieldSpec): string {
    return this.translate.instant(fieldLabelKey(field));
  }

  hintKey(field: ChannelFieldSpec): string | null {
    const kind = this.kind();
    return kind ? fieldHintKey(kind, field) : null;
  }

  helpKey(kind: ChannelKindSpec): string {
    return kindHelpKey(kind);
  }

  maxLength(field: ChannelFieldSpec): number | null {
    return fieldMaxLength(field);
  }

  describedBy(field: ChannelFieldSpec): string | null {
    const ids: string[] = [];
    if (this.hintKey(field)) ids.push(this.id(`${field.name}-hint`));
    if (this.fieldIssue(field)) ids.push(this.id(`${field.name}-err`));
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
    const kind = channelKind(id ?? '');
    this.wipe();
    this.kindId.set(kind ? kind.kind : '');
    this.form.set(kind ? initialFormValues(kind, null) : null);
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
    setTimeout(() => this.host.nativeElement.querySelector<HTMLElement>(`#${this.id(name)}`)?.focus(), 0);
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
    if (validateForm(kind, this.existing(), form).blocking) {
      this.focusFirstProblem();
      return;
    }
    const existing = this.existing();
    this.saving.set(true);
    const call =
      existing === null
        ? this.api.create(this.clusterId, buildCreateDto(kind, form))
        : this.api.update(this.clusterId, existing.id, buildUpdateDto(kind, existing, form));
    call.subscribe({
      next: (saved) => {
        this.saving.set(false);
        this.wipe();
        this.ref?.close(saved);
      },
      error: (err: unknown) => this.onSaveError(err, kind),
    });
  }

  private onSaveError(err: unknown, kind: ChannelKindSpec): void {
    this.saving.set(false);
    const names = kind.fields.map((f) => f.name);
    const info = classifyChannelError(err, names);
    this.error.set(info);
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
    this.saving.set(true);
    this.api.get(this.clusterId, existing.id).subscribe({
      next: (fresh) => {
        this.saving.set(false);
        const kind = channelKind(fresh.kind);
        this.wipe();
        this.existing.set(fresh);
        this.kindId.set(fresh.kind);
        this.form.set(kind ? initialFormValues(kind, fresh) : null);
        this.touched.set(new Set());
        this.attempted.set(false);
        this.error.set(null);
        this.serverFields.set(new Set());
      },
      error: (err: unknown) => {
        this.saving.set(false);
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
