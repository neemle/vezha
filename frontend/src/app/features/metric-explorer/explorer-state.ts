import { isMetricKey } from '../../core/utils/metric-matcher';

/**
 * VEZHA-208 S13a: the pure state rules of the metric explorer: which ranges and resolutions the
 * history API supports, how a request window is cut, and how the view's state travels in the URL
 * (501.2.5: what a returning or link-sharing user should see lives in the address).
 *
 * The API (`GET .../historical-metrics`) clamps `intervalMinutes` to 1 to 60 and answers one row
 * per (bucket, metric key) for the WHOLE window, so the explorer bounds the number of buckets per
 * series and with it the size of the answer.
 */

const MINUTE_MS = 60_000;
const HOUR_MS = 3_600_000;

/** The resolutions offered, in minutes: the divisors of 60, so a bucket never straddles an hour. */
export const RESOLUTIONS: readonly number[] = [1, 2, 5, 10, 15, 30, 60];

/** The smallest and largest resolution the API takes (it clamps the rest into this span). */
export const API_MIN_INTERVAL = 1;
export const API_MAX_INTERVAL = 60;

/**
 * The most buckets one series may have in a request. The answer holds one row per bucket and per
 * metric key the server reports (about 30 today), so 2200 buckets are about 66 000 rows. The
 * 90 days of history at the coarsest resolution (2160 buckets) fit; a finer resolution than the
 * range allows is refused instead of being sent.
 */
export const MAX_BUCKETS_PER_SERIES = 2200;

/** The most series drawn at once: the palette has 12 colours. */
export const MAX_SERIES = 12;

/** `auto` picks the finest resolution that keeps a chart readable (at most this many buckets). */
export const AUTO_TARGET_BUCKETS = 500;

export interface RangePreset {
  id: string;
  hours: number;
  labelKey: string;
}

export const RANGE_PRESETS: readonly RangePreset[] = [
  { id: '1h', hours: 1, labelKey: 'explorer.range1h' },
  { id: '6h', hours: 6, labelKey: 'explorer.range6h' },
  { id: '24h', hours: 24, labelKey: 'explorer.range24h' },
  { id: '7d', hours: 168, labelKey: 'explorer.range7d' },
  { id: '30d', hours: 720, labelKey: 'explorer.range30d' },
  { id: '90d', hours: 2160, labelKey: 'explorer.range90d' },
];

export const CUSTOM_RANGE_ID = 'custom';
export const DEFAULT_RANGE_ID = '6h';

export type ResolutionChoice = 'auto' | number;

export interface TimeWindow {
  from: number;
  to: number;
}

export interface ResolvedResolution {
  minutes: number;
  /** The resolution asked for was too fine for the range and was raised. */
  adjusted: boolean;
}

/** Buckets a window has at a resolution (at least one). */
export function bucketCount(windowMs: number, minutes: number): number {
  return Math.max(1, Math.ceil(windowMs / (minutes * MINUTE_MS)));
}

/** The resolutions whose bucket count stays within `MAX_BUCKETS_PER_SERIES`. */
export function allowedResolutions(windowMs: number): number[] {
  return RESOLUTIONS.filter((m) => bucketCount(windowMs, m) <= MAX_BUCKETS_PER_SERIES);
}

/** The finest resolution with at most `AUTO_TARGET_BUCKETS` buckets, else the coarsest allowed. */
export function autoResolution(windowMs: number): number {
  const fit = RESOLUTIONS.find((m) => bucketCount(windowMs, m) <= AUTO_TARGET_BUCKETS);
  return fit ?? API_MAX_INTERVAL;
}

/**
 * The resolution a request uses: `auto`, or the one chosen if the range allows it, else the
 * finest the range allows. Always within the API's 1 to 60 minutes.
 */
export function resolveResolution(choice: ResolutionChoice, windowMs: number): ResolvedResolution {
  if (choice === 'auto') return { minutes: autoResolution(windowMs), adjusted: false };
  const allowed = allowedResolutions(windowMs);
  if (allowed.includes(choice)) return { minutes: choice, adjusted: false };
  return { minutes: allowed[0] ?? API_MAX_INTERVAL, adjusted: true };
}

/** A preset longer than the history the server holds cannot be chosen. */
export function presetDisabled(hours: number, span: TimeWindow | null): boolean {
  return span !== null && hours * HOUR_MS > span.to - span.from;
}

/** `YYYY-MM-DD` of an instant in the viewer's time zone (the value of a date input). */
export function toDateInput(ms: number): string {
  const d = new Date(ms);
  const month = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${d.getFullYear()}-${month}-${day}`;
}

const DAY_PATTERN = /^\d{4}-\d{2}-\d{2}$/;

/** The first or last millisecond of a local `YYYY-MM-DD` day; `NaN` for anything else. */
export function dayBound(value: string, end: boolean): number {
  if (!DAY_PATTERN.test(value)) return Number.NaN;
  const [y, m, d] = value.split('-').map(Number);
  const date = end ? new Date(y, m - 1, d, 23, 59, 59, 999) : new Date(y, m - 1, d, 0, 0, 0, 0);
  // new Date rolls 2026-02-31 over to March: reject a day that is not on the calendar
  return date.getMonth() === m - 1 && date.getDate() === d ? date.getTime() : Number.NaN;
}

export interface RangeChoice {
  /** A preset id of `RANGE_PRESETS`, or `custom`. */
  id: string;
  /** The custom range's days (`YYYY-MM-DD`). */
  from: string;
  to: string;
}

/**
 * The window a range choice asks for. A preset is counted back from the newest data (`span.to`),
 * or from `now` when the server's span is unknown; a custom range is whole local days cut to the
 * span. `null` when the choice is unusable (an unknown preset, a custom range with a missing,
 * invalid or reversed day, or one that lies outside the history).
 */
export function windowFor(choice: RangeChoice, span: TimeWindow | null, now: number): TimeWindow | null {
  if (choice.id === CUSTOM_RANGE_ID) {
    const from = dayBound(choice.from, false);
    const to = dayBound(choice.to, true);
    if (Number.isNaN(from) || Number.isNaN(to) || from > to) return null;
    const lo = span ? Math.max(from, span.from) : from;
    const hi = span ? Math.min(to, span.to) : to;
    return lo <= hi ? { from: lo, to: hi } : null;
  }
  const preset = RANGE_PRESETS.find((p) => p.id === choice.id);
  if (!preset) return null;
  const to = span ? span.to : now;
  return { from: to - preset.hours * HOUR_MS, to };
}

/** The state the URL carries. */
export interface ExplorerUrlState {
  range: RangeChoice;
  resolution: ResolutionChoice;
  keys: string[];
}

export const DEFAULT_URL_STATE: ExplorerUrlState = {
  range: { id: DEFAULT_RANGE_ID, from: '', to: '' },
  resolution: 'auto',
  keys: [],
};

/**
 * Reads the state from query parameters (`range`, `from`, `to`, `res`, and one `m` per metric
 * key). Anything invalid falls back to the default of its field: a hand-edited or stale link
 * never breaks the page, and a key must be a metric key (printable ASCII, bounded).
 */
export function parseExplorerParams(params: {
  get(name: string): string | null;
  getAll(name: string): string[];
}): ExplorerUrlState {
  const rangeId = params.get('range');
  const known = rangeId === CUSTOM_RANGE_ID || RANGE_PRESETS.some((p) => p.id === rangeId);
  const range: RangeChoice = { id: known ? (rangeId as string) : DEFAULT_RANGE_ID, from: '', to: '' };
  if (range.id === CUSTOM_RANGE_ID) {
    const from = params.get('from') ?? '';
    const to = params.get('to') ?? '';
    if (Number.isNaN(dayBound(from, false)) || Number.isNaN(dayBound(to, true))) {
      range.id = DEFAULT_RANGE_ID;
    } else {
      range.from = from;
      range.to = to;
    }
  }
  const resRaw = params.get('res');
  const resNum = resRaw === null ? Number.NaN : Number(resRaw);
  const resolution: ResolutionChoice = RESOLUTIONS.includes(resNum) ? resNum : 'auto';
  const keys: string[] = [];
  for (const key of params.getAll('m')) {
    if (isMetricKey(key) && !keys.includes(key) && keys.length < MAX_SERIES) keys.push(key);
  }
  return { range, resolution, keys };
}

/** The query parameters of a state; a default value is omitted so the plain URL stays short. */
export function toExplorerParams(state: ExplorerUrlState): Record<string, string | string[] | null> {
  const custom = state.range.id === CUSTOM_RANGE_ID;
  return {
    range: state.range.id === DEFAULT_RANGE_ID ? null : state.range.id,
    from: custom ? state.range.from : null,
    to: custom ? state.range.to : null,
    res: state.resolution === 'auto' ? null : String(state.resolution),
    // only a key the reader would accept: a key the history holds but a link cannot carry
    // (odd characters from an agent) stays out of the address rather than being dropped on reload
    m: state.keys.some(isMetricKey) ? state.keys.filter(isMetricKey) : null,
  };
}
