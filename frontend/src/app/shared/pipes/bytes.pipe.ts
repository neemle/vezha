import { Pipe, PipeTransform } from '@angular/core';

interface ByteUnit {
  suffix: string;
  threshold: number;
}

const BYTE_UNITS: ByteUnit[] = [
  { suffix: 'PB', threshold: 1125899906842624 },
  { suffix: 'TB', threshold: 1099511627776 },
  { suffix: 'GB', threshold: 1073741824 },
  { suffix: 'MB', threshold: 1048576 },
  { suffix: 'KB', threshold: 1024 },
];

@Pipe({
  name: 'bytes',
  standalone: true,
})
export class BytesPipe implements PipeTransform {
  transform(value: number | null | undefined, decimals: number = 1): string {
    if (value === null || value === undefined) {
      return '';
    }

    if (value === 0) {
      return '0 B';
    }

    for (const unit of BYTE_UNITS) {
      if (Math.abs(value) >= unit.threshold) {
        return `${(value / unit.threshold).toFixed(decimals)} ${unit.suffix}`;
      }
    }

    return `${value} B`;
  }
}
