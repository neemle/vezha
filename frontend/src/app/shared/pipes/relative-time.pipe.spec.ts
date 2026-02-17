import { RelativeTimePipe } from './relative-time.pipe';

describe('RelativeTimePipe', () => {
  let pipe: RelativeTimePipe;

  beforeEach(() => {
    pipe = new RelativeTimePipe();
  });

  it('should create an instance', () => {
    expect(pipe).toBeTruthy();
  });

  it('should return empty string for null', () => {
    expect(pipe.transform(null)).toBe('');
  });

  it('should return empty string for undefined', () => {
    expect(pipe.transform(undefined)).toBe('');
  });

  it('should return empty string for empty string', () => {
    expect(pipe.transform('')).toBe('');
  });

  it('should return "just now" for future dates', () => {
    const future = new Date(Date.now() + 60000).toISOString();
    expect(pipe.transform(future)).toBe('just now');
  });

  it('should return "just now" for dates less than 5 seconds ago', () => {
    const recent = new Date(Date.now() - 2000).toISOString();
    expect(pipe.transform(recent)).toBe('just now');
  });

  it('should return seconds ago for dates 5-59 seconds ago', () => {
    const date = new Date(Date.now() - 30000).toISOString();
    const result = pipe.transform(date);
    expect(result).toMatch(/^\d+ seconds? ago$/);
  });

  it('should return "1 minute ago" for dates ~60 seconds ago', () => {
    const date = new Date(Date.now() - 60000).toISOString();
    expect(pipe.transform(date)).toBe('1 minute ago');
  });

  it('should return minutes ago for dates 2-59 minutes ago', () => {
    const date = new Date(Date.now() - 5 * 60 * 1000).toISOString();
    expect(pipe.transform(date)).toBe('5 minutes ago');
  });

  it('should return "1 hour ago" for dates ~1 hour ago', () => {
    const date = new Date(Date.now() - 3600 * 1000).toISOString();
    expect(pipe.transform(date)).toBe('1 hour ago');
  });

  it('should return hours ago for dates 2-23 hours ago', () => {
    const date = new Date(Date.now() - 3 * 3600 * 1000).toISOString();
    expect(pipe.transform(date)).toBe('3 hours ago');
  });

  it('should return "1 day ago" for dates ~1 day ago', () => {
    const date = new Date(Date.now() - 86400 * 1000).toISOString();
    expect(pipe.transform(date)).toBe('1 day ago');
  });

  it('should return days ago for dates 2-6 days ago', () => {
    const date = new Date(Date.now() - 5 * 86400 * 1000).toISOString();
    expect(pipe.transform(date)).toBe('5 days ago');
  });

  it('should return "1 week ago" for dates ~1 week ago', () => {
    const date = new Date(Date.now() - 7 * 86400 * 1000).toISOString();
    expect(pipe.transform(date)).toBe('1 week ago');
  });

  it('should return weeks ago for dates 2-3 weeks ago', () => {
    const date = new Date(Date.now() - 14 * 86400 * 1000).toISOString();
    expect(pipe.transform(date)).toBe('2 weeks ago');
  });

  it('should return "1 month ago" for dates ~30 days ago', () => {
    const date = new Date(Date.now() - 30 * 86400 * 1000).toISOString();
    expect(pipe.transform(date)).toBe('1 month ago');
  });

  it('should return months ago for dates 2-11 months ago', () => {
    const date = new Date(Date.now() - 90 * 86400 * 1000).toISOString();
    expect(pipe.transform(date)).toBe('3 months ago');
  });

  it('should return "1 year ago" for dates ~365 days ago', () => {
    const date = new Date(Date.now() - 365 * 86400 * 1000).toISOString();
    expect(pipe.transform(date)).toBe('1 year ago');
  });

  it('should return years ago for dates 2+ years ago', () => {
    const date = new Date(Date.now() - 730 * 86400 * 1000).toISOString();
    expect(pipe.transform(date)).toBe('2 years ago');
  });

  it('should handle exact boundary at 5 seconds', () => {
    const date = new Date(Date.now() - 5000).toISOString();
    expect(pipe.transform(date)).toBe('5 seconds ago');
  });
});
