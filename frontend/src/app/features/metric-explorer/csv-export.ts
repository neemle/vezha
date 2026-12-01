import { InjectionToken } from '@angular/core';
import { ExplorerDataset } from './explorer-series';

/**
 * VEZHA-208 S13a: CSV export of the visible series of the metric explorer (RFC 4180).
 *
 * Metric keys come from the monitored host's agent, so a key is attacker-influenced text that a
 * spreadsheet would read as a FORMULA if it began with `=`, `+`, `-` or `@` (CSV injection). Every
 * TEXT cell that begins with one of those (or with a tab, carriage return or line feed, which
 * spreadsheets also treat as a formula lead-in) is prefixed with an apostrophe, which a
 * spreadsheet shows as plain text. The test looks past leading white space and zero-width
 * characters and also knows the fullwidth forms of the four characters (QA hardening: the
 * original test was the first character alone). Numbers are written from a number, never from
 * text, so a negative value keeps its minus sign and is not touched.
 */

const FORMULA_LEAD = /^[\t\r\n]|^[\s\u200b-\u200f\u2060]*[=+\-@\uff1d\uff0b\uff0d\uff20]/;

/** A text cell: formula-hardened, then quoted when it holds a comma, a quote or a line break. */
export function csvText(value: string): string {
  const safe = FORMULA_LEAD.test(value) ? `'${value}` : value;
  return /[",\r\n]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
}

/** A number cell: the number as written by JavaScript, empty for a gap or a non-finite number. */
export function csvNumber(value: number | null): string {
  return value !== null && Number.isFinite(value) ? String(value) : '';
}

export type CsvStat = 'avg' | 'min' | 'max';
const STATS: readonly CsvStat[] = ['avg', 'min', 'max'];

/**
 * The CSV of the given keys of a dataset: a `time_utc` column (ISO 8601) and, per key, its
 * average, minimum and maximum of each bucket. A key the dataset has no column for is skipped, as
 * is a bucket-less dataset (the file is then the header alone). Lines end with CRLF.
 */
export function buildCsv(dataset: ExplorerDataset, keys: readonly string[]): string {
  const present = keys.filter((k) => dataset.columns.has(k));
  const header = ['time_utc', ...present.flatMap((k) => STATS.map((s) => `${k} ${s}`))].map(csvText);
  const lines: string[] = [header.join(',')];
  dataset.times.forEach((t, i) => {
    const cells = [new Date(t).toISOString()];
    for (const key of present) {
      const col = dataset.columns.get(key);
      for (const stat of STATS) cells.push(csvNumber(col ? col[stat][i] : null));
    }
    lines.push(cells.join(','));
  });
  return lines.join('\r\n') + '\r\n';
}

/** A file name from free text: letters, digits, dot, dash and underscore only, bounded. */
export function safeFileName(text: string, extension: string): string {
  const base = text.replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^[._]+/, '').slice(0, 80);
  return `${base || 'metrics'}.${extension}`;
}

/**
 * The way a page hands a text file to the browser. A token, so a spec (or a host without a DOM
 * download, such as an embedded view) can provide its own: the Angular unit-test system cannot
 * mock a relative import.
 */
export const DOWNLOAD_TEXT_FILE = new InjectionToken<typeof downloadTextFile>('DOWNLOAD_TEXT_FILE', {
  providedIn: 'root',
  factory: () => downloadTextFile,
});

/** Hands a text to the browser as a file download. */
export function downloadTextFile(fileName: string, text: string, mime = 'text/csv;charset=utf-8'): void {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const link = document.createElement('a');
  link.href = url;
  link.download = fileName;
  link.rel = 'noopener';
  document.body.appendChild(link);
  link.click();
  link.remove();
  // revoked after the browser has taken the file: some browsers start the save a tick later
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
