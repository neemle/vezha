import { Pipe, PipeTransform } from '@angular/core';

interface TimeUnit {
  label: string;
  seconds: number;
}

const TIME_UNITS: TimeUnit[] = [
  { label: 'year', seconds: 31536000 },
  { label: 'month', seconds: 2592000 },
  { label: 'week', seconds: 604800 },
  { label: 'day', seconds: 86400 },
  { label: 'hour', seconds: 3600 },
  { label: 'minute', seconds: 60 },
  { label: 'second', seconds: 1 },
];

@Pipe({
  name: 'relativeTime',
  standalone: true,
})
export class RelativeTimePipe implements PipeTransform {
  transform(value: string | null | undefined): string {
    if (!value) {
      return '';
    }

    const date = new Date(value);
    const now = Date.now();
    const diffSeconds = Math.floor((now - date.getTime()) / 1000);

    if (diffSeconds < 0) {
      return 'just now';
    }

    if (diffSeconds < 5) {
      return 'just now';
    }

    for (const unit of TIME_UNITS) {
      const count = Math.floor(diffSeconds / unit.seconds);
      if (count >= 1) {
        return `${count} ${unit.label}${count > 1 ? 's' : ''} ago`;
      }
    }

    return 'just now';
  }
}
