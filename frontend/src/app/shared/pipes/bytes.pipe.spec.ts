import { BytesPipe } from './bytes.pipe';

describe('BytesPipe', () => {
  let pipe: BytesPipe;

  beforeEach(() => {
    pipe = new BytesPipe();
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

  it('should return "0 B" for zero', () => {
    expect(pipe.transform(0)).toBe('0 B');
  });

  it('should return bytes for values less than 1024', () => {
    expect(pipe.transform(500)).toBe('500 B');
  });

  it('should return bytes for value of 1', () => {
    expect(pipe.transform(1)).toBe('1 B');
  });

  it('should return KB for values >= 1024', () => {
    expect(pipe.transform(1024)).toBe('1.0 KB');
  });

  it('should return KB with decimal for non-exact values', () => {
    expect(pipe.transform(1536)).toBe('1.5 KB');
  });

  it('should return MB for values >= 1048576', () => {
    expect(pipe.transform(1048576)).toBe('1.0 MB');
  });

  it('should return MB with decimals', () => {
    expect(pipe.transform(5 * 1048576)).toBe('5.0 MB');
  });

  it('should return GB for values >= 1073741824', () => {
    expect(pipe.transform(1073741824)).toBe('1.0 GB');
  });

  it('should return GB with decimal precision', () => {
    expect(pipe.transform(2.5 * 1073741824)).toBe('2.5 GB');
  });

  it('should return TB for values >= 1099511627776', () => {
    expect(pipe.transform(1099511627776)).toBe('1.0 TB');
  });

  it('should return PB for values >= 1125899906842624', () => {
    expect(pipe.transform(1125899906842624)).toBe('1.0 PB');
  });

  it('should respect custom decimals parameter', () => {
    expect(pipe.transform(1536, 2)).toBe('1.50 KB');
  });

  it('should respect zero decimals', () => {
    expect(pipe.transform(1536, 0)).toBe('2 KB');
  });

  it('should handle negative values', () => {
    expect(pipe.transform(-1048576)).toBe('-1.0 MB');
  });

  it('should handle negative values below threshold', () => {
    expect(pipe.transform(-500)).toBe('-500 B');
  });

  it('should use default decimals of 1', () => {
    expect(pipe.transform(2048)).toBe('2.0 KB');
  });

  it('should handle large TB values', () => {
    expect(pipe.transform(5 * 1099511627776)).toBe('5.0 TB');
  });

  it('should handle values just below KB threshold', () => {
    expect(pipe.transform(1023)).toBe('1023 B');
  });
});
