import { Pipe, PipeTransform } from '@angular/core';

/**
 * Format an ISO-8601 timestamp (as emitted by the backend) in the user's
 * local timezone, seconds precision, suitable for dense tables and
 * inline captions. Trims sub-second fractions and the verbose offset so
 * the result reads "2026-04-22 21:36:05" rather than the raw
 * "2026-04-23T21:36:05.615178740+00:00".
 *
 * Passing null/empty returns an em-dash so callers don't need to guard.
 *
 * Format modes:
 *   'short'  — "2026-04-22 21:36:05" (default; monospace-friendly)
 *   'human'  — "Apr 22, 2026, 9:36:05 PM" (locale-sensitive)
 *   'date'   — "2026-04-22"
 *   'time'   — "21:36:05"
 */
@Pipe({
  name: 'localDatetime',
  standalone: true,
})
export class LocalDatetimePipe implements PipeTransform {
  transform(
    value: string | number | Date | null | undefined,
    mode: 'short' | 'human' | 'date' | 'time' = 'short',
  ): string {
    if (value === null || value === undefined || value === '') return '—';
    const d = value instanceof Date ? value : new Date(value);
    if (Number.isNaN(d.getTime())) return String(value);

    const pad = (n: number) => n.toString().padStart(2, '0');
    const yyyy = d.getFullYear();
    const mm = pad(d.getMonth() + 1);
    const dd = pad(d.getDate());
    const hh = pad(d.getHours());
    const mi = pad(d.getMinutes());
    const ss = pad(d.getSeconds());

    switch (mode) {
      case 'human':
        return d.toLocaleString(undefined, {
          year: 'numeric',
          month: 'short',
          day: 'numeric',
          hour: 'numeric',
          minute: '2-digit',
          second: '2-digit',
        });
      case 'date':
        return `${yyyy}-${mm}-${dd}`;
      case 'time':
        return `${hh}:${mi}:${ss}`;
      case 'short':
      default:
        return `${yyyy}-${mm}-${dd} ${hh}:${mi}:${ss}`;
    }
  }
}
