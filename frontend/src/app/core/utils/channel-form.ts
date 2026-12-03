import {
  ChannelFieldSpec,
  ChannelKindSpec,
  ChannelLimits,
  FieldIssue,
  checkField,
} from '../models/channel-kind-catalog';
import {
  ChannelMinSeverity,
  ClusterChannel,
  CreateClusterChannelDto,
  UpdateClusterChannelDto,
} from '../models/notification-channel.model';

/**
 * VEZHA-208 S7c: the pure rules of the channel form (no Angular, no DOM): the starting values, the
 * checks, the destination-change rule and the request bodies.
 *
 * SECRETS. The server never returns a secret: a secret field that is set comes back as the
 * placeholder and one that is not set is absent. So the form never holds a stored secret; for each
 * secret field it holds a MODE:
 *   - `unset`   : nothing is stored (create, or an optional secret never set). The input is empty.
 *   - `kept`    : a secret is stored and stays. Nothing is sent for it (a secret left out keeps its
 *                 stored value; the page does not rely on the placeholder text).
 *   - `replace` : the user types a new value; that value (and only that) is sent.
 *   - `cleared` : the user removes an optional secret; `""` is sent.
 * and the text typed (`values[name]`), which is never pre-filled from the server.
 *
 * DESTINATION. The server refuses an update that changes an ADDRESS (a field whose old or new value
 * contains `://`) while it keeps a stored secret: a kept secret would be sent to an address the
 * caller chose. `destinationChanged` mirrors that rule so the form can say so before sending.
 */
export type SecretMode = 'unset' | 'kept' | 'replace' | 'cleared';

export interface ChannelFormValues {
  displayName: string;
  enabled: boolean;
  minSeverity: ChannelMinSeverity;
  /** Null while the box is empty or not a number. */
  maxAttempts: number | null;
  backoffSeconds: number | null;
  /** Plain fields: the current text. Secret fields: the text the user typed (never from the server). */
  values: Record<string, string>;
  secretModes: Record<string, SecretMode>;
}

export function initialFormValues(
  kind: ChannelKindSpec,
  existing: ClusterChannel | null,
  limits: ChannelLimits,
): ChannelFormValues {
  const values: Record<string, string> = {};
  const secretModes: Record<string, SecretMode> = {};
  for (const field of kind.fields) {
    if (field.secret) {
      values[field.name] = '';
      // Present in the answer at all means "set": whatever the text is, it is not copied.
      secretModes[field.name] =
        existing !== null && Object.prototype.hasOwnProperty.call(existing.config, field.name)
          ? 'kept'
          : 'unset';
    } else {
      values[field.name] = existing?.config[field.name] ?? '';
    }
  }
  return {
    displayName: existing?.displayName ?? '',
    enabled: existing?.enabled ?? true,
    minSeverity: existing?.minSeverity ?? limits.defaultMinSeverity,
    maxAttempts: existing?.retry.maxAttempts ?? limits.maxAttempts.default,
    backoffSeconds: existing?.retry.backoffSeconds ?? limits.backoffSeconds.default,
    values,
    secretModes,
  };
}

const isAddress = (value: string | undefined): boolean => value !== undefined && value.includes('://');

/**
 * Whether saving `form` over `existing` moves the destination, by the server's rule: an address
 * field whose old or new value contains `://` changes. A plain address field is compared with its
 * stored value; a secret address field (a webhook URL) that is being replaced counts as changed
 * (the stored URL is not known to the page; an identical retyped URL is the one case this
 * over-reports, and it only costs retyping the other secrets).
 */
export function destinationChanged(
  kind: ChannelKindSpec,
  existing: ClusterChannel | null,
  form: ChannelFormValues,
): boolean {
  if (existing === null) return false;
  return kind.fields.some((field) => {
    if (field.secret) {
      if (!field.address) return false;
      const mode = form.secretModes[field.name];
      return mode === 'cleared' || (mode === 'replace' && form.values[field.name].trim() !== '');
    }
    const before = existing.config[field.name] === '' ? undefined : existing.config[field.name];
    const typed = form.values[field.name].trim();
    const after = typed === '' ? undefined : typed;
    return before !== after && (isAddress(before) || isAddress(after));
  });
}

/** The secret fields whose stored value stays (mode `kept`). */
export function keptSecrets(kind: ChannelKindSpec, form: ChannelFormValues): ChannelFieldSpec[] {
  return kind.fields.filter((f) => f.secret && form.secretModes[f.name] === 'kept');
}

/**
 * The kept secrets that must be typed again because the destination changed. Empty when the
 * destination is the same or nothing is kept.
 */
export function mustRetype(
  kind: ChannelKindSpec,
  existing: ClusterChannel | null,
  form: ChannelFormValues,
): ChannelFieldSpec[] {
  return destinationChanged(kind, existing, form) ? keptSecrets(kind, form) : [];
}

export interface FormIssues {
  /** Per config field. */
  fields: Record<string, FieldIssue>;
  displayName: FieldIssue | null;
  maxAttempts: FieldIssue | null;
  backoffSeconds: FieldIssue | null;
  /** The kept secrets to type again (the destination changed). */
  retype: ChannelFieldSpec[];
  /** More than one of the `atMostOneOf` fields is set. */
  atMostOne: FieldIssue | null;
  /** True when anything above blocks the submit. */
  blocking: boolean;
}

export function validateForm(
  kind: ChannelKindSpec,
  existing: ClusterChannel | null,
  form: ChannelFormValues,
  limits: ChannelLimits,
): FormIssues {
  const fields: Record<string, FieldIssue> = {};
  const retype = mustRetype(kind, existing, form);
  for (const field of kind.fields) {
    const text = form.values[field.name].trim();
    if (field.secret) {
      const mode = form.secretModes[field.name];
      if (mode === 'kept') {
        if (retype.includes(field)) fields[field.name] = { key: 'channels.error.retype' };
        continue;
      }
      if (mode === 'cleared') {
        if (field.required) fields[field.name] = { key: 'channels.error.required' };
        continue;
      }
      if (mode === 'replace' && text === '') {
        fields[field.name] = { key: 'channels.error.enterOrCancel' };
        continue;
      }
    }
    const issue = checkField(field, text);
    if (issue) fields[field.name] = issue;
  }

  let displayName: FieldIssue | null = null;
  if (form.displayName.trim().length > limits.nameMaxLength) {
    displayName = { key: 'channels.rule.tooLong', params: { max: limits.nameMaxLength } };
  } else if (/[\u0000-\u001f\u007f]/.test(form.displayName)) {
    displayName = { key: 'channels.error.controlChars' };
  }

  const number = (
    value: number | null,
    limit: { min: number; max: number },
  ): FieldIssue | null =>
    value !== null && Number.isInteger(value) && value >= limit.min && value <= limit.max
      ? null
      : { key: 'channels.rule.range', params: { min: limit.min, max: limit.max } };
  const maxAttempts = number(form.maxAttempts, limits.maxAttempts);
  const backoffSeconds = number(form.backoffSeconds, limits.backoffSeconds);

  let atMostOne: FieldIssue | null = null;
  if (kind.atMostOneOf) {
    const set = kind.atMostOneOf.filter((name) => (form.values[name] ?? '').trim() !== '');
    if (set.length > 1) atMostOne = { key: 'channels.error.atMostOne' };
  }

  const blocking =
    Object.keys(fields).length > 0 ||
    displayName !== null ||
    maxAttempts !== null ||
    backoffSeconds !== null ||
    retype.length > 0 ||
    atMostOne !== null;
  return { fields, displayName, maxAttempts, backoffSeconds, retype, atMostOne, blocking };
}

/** The `config` object to send: plain fields with a value, and the secrets by their mode. */
export function buildConfig(
  kind: ChannelKindSpec,
  form: ChannelFormValues,
  creating: boolean,
): Record<string, string> {
  const config: Record<string, string> = {};
  for (const field of kind.fields) {
    const text = form.values[field.name].trim();
    if (!field.secret) {
      // A plain field left empty is left out: on an update that removes it, and the server default applies.
      if (text !== '') config[field.name] = text;
      continue;
    }
    const mode = form.secretModes[field.name];
    if (mode === 'cleared' && !creating) {
      config[field.name] = '';
    } else if ((mode === 'replace' || mode === 'unset') && text !== '') {
      config[field.name] = text;
    }
    // 'kept': left out, the server keeps the stored value
  }
  return config;
}

function retryOf(form: ChannelFormValues, limits: ChannelLimits): { maxAttempts: number; backoffSeconds: number } {
  return {
    maxAttempts: form.maxAttempts ?? limits.maxAttempts.default,
    backoffSeconds: form.backoffSeconds ?? limits.backoffSeconds.default,
  };
}

export function buildCreateDto(
  kind: ChannelKindSpec,
  form: ChannelFormValues,
  limits: ChannelLimits,
): CreateClusterChannelDto {
  const dto: CreateClusterChannelDto = {
    kind: kind.kind,
    config: buildConfig(kind, form, true),
    enabled: form.enabled,
    minSeverity: form.minSeverity,
    retry: retryOf(form, limits),
  };
  const name = form.displayName.trim();
  if (name !== '') dto.displayName = name;
  return dto;
}

export function buildUpdateDto(
  kind: ChannelKindSpec,
  existing: ClusterChannel,
  form: ChannelFormValues,
  limits: ChannelLimits,
): UpdateClusterChannelDto {
  const name = form.displayName.trim();
  return {
    expectedVersion: existing.version,
    config: buildConfig(kind, form, false),
    displayName: name === '' ? null : name,
    enabled: form.enabled,
    minSeverity: form.minSeverity,
    retry: retryOf(form, limits),
  };
}
