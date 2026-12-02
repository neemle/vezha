import { buildCsv, csvNumber, csvText, downloadTextFile, safeFileName } from './csv-export';
import { ExplorerDataset } from './explorer-series';

const T1 = Date.UTC(2026, 0, 1, 10, 0, 0);
const T2 = Date.UTC(2026, 0, 1, 10, 5, 0);

function dataset(columns: Record<string, { avg: (number | null)[]; min: (number | null)[]; max: (number | null)[] }>): ExplorerDataset {
  return { times: [T1, T2], keys: Object.keys(columns).sort(), columns: new Map(Object.entries(columns)) };
}

describe('csvText', () => {
  it('leaves a plain text alone', () => {
    expect(csvText('cpu.total_pct avg')).toBe('cpu.total_pct avg');
    expect(csvText('')).toBe('');
  });

  it('quotes a text with a comma, a quote or a line break and doubles the quotes', () => {
    expect(csvText('a,b')).toBe('"a,b"');
    expect(csvText('say "hi"')).toBe('"say ""hi"""');
    expect(csvText('line1\nline2')).toBe('"line1\nline2"');
    expect(csvText('a\r\nb')).toBe('"a\r\nb"');
  });

  it.each(['=', '+', '-', '@', '\t', '\r'])('prefixes a text that starts with %j', (lead) => {
    expect(csvText(`${lead}1+1`).replace(/^"/, '')).toMatch(/^'/);
  });

  it('prefixes the classic payloads so no spreadsheet reads them as a formula', () => {
    expect(csvText('=SUM(A1:A9)')).toBe("'=SUM(A1:A9)");
    expect(csvText('+1+1')).toBe("'+1+1");
    expect(csvText('-2+3')).toBe("'-2+3");
    expect(csvText('@SUM(1,1)')).toBe(`"'@SUM(1,1)"`);
    expect(csvText('=HYPERLINK("http://evil","x")')).toBe(`"'=HYPERLINK(""http://evil"",""x"")"`);
    expect(csvText('=cmd|\' /C calc\'!A0')).toBe(`'=cmd|' /C calc'!A0`);
  });

  it('prefixes before quoting, so the apostrophe sits inside the quotes', () => {
    expect(csvText('=a,b')).toBe(`"'=a,b"`);
  });

  it('does not prefix a text that merely contains a formula character later on', () => {
    expect(csvText('a=b')).toBe('a=b');
    expect(csvText('x-y')).toBe('x-y');
    expect(csvText("'=already")).toBe("'=already");
  });
});

describe('csvNumber', () => {
  it('writes a number as a number, a negative one with its minus sign and no apostrophe', () => {
    expect(csvNumber(12.5)).toBe('12.5');
    expect(csvNumber(-3.25)).toBe('-3.25');
    expect(csvNumber(0)).toBe('0');
  });

  it('writes a gap and a non-finite number as an empty cell', () => {
    expect(csvNumber(null)).toBe('');
    expect(csvNumber(Number.NaN)).toBe('');
    expect(csvNumber(Number.POSITIVE_INFINITY)).toBe('');
  });
});

describe('buildCsv', () => {
  const ds = dataset({
    'cpu.total_pct': { avg: [10, 20], min: [8, 18], max: [12, 22] },
    'net.rx_kib_s': { avg: [-1.5, null], min: [-2, null], max: [-1, null] },
  });

  it('writes a header and one CRLF-ended line per bucket, avg min max per key', () => {
    expect(buildCsv(ds, ['cpu.total_pct', 'net.rx_kib_s'])).toBe(
      [
        'time_utc,cpu.total_pct avg,cpu.total_pct min,cpu.total_pct max,net.rx_kib_s avg,net.rx_kib_s min,net.rx_kib_s max',
        '2026-01-01T10:00:00.000Z,10,8,12,-1.5,-2,-1',
        '2026-01-01T10:05:00.000Z,20,18,22,,,',
        '',
      ].join('\r\n'),
    );
  });

  it('exports only the keys asked for, in the order asked', () => {
    expect(buildCsv(ds, ['net.rx_kib_s']).split('\r\n')[0]).toBe(
      'time_utc,net.rx_kib_s avg,net.rx_kib_s min,net.rx_kib_s max',
    );
    expect(buildCsv(ds, ['net.rx_kib_s', 'cpu.total_pct']).split('\r\n')[0].startsWith(
      'time_utc,net.rx_kib_s avg',
    )).toBe(true);
  });

  it('skips a key the dataset has no column for', () => {
    expect(buildCsv(ds, ['nope', 'cpu.total_pct']).split('\r\n')[0]).toBe(
      'time_utc,cpu.total_pct avg,cpu.total_pct min,cpu.total_pct max',
    );
  });

  it('is the header alone for no key and for no bucket', () => {
    expect(buildCsv(ds, [])).toBe('time_utc\r\n2026-01-01T10:00:00.000Z\r\n2026-01-01T10:05:00.000Z\r\n');
    expect(buildCsv({ times: [], keys: [], columns: new Map() }, ['x'])).toBe('time_utc\r\n');
  });

  it('hardens a hostile key in the header and leaves the numbers untouched', () => {
    const hostile = dataset({ '=cmd|calc': { avg: [-5, 6], min: [-6, 5], max: [-4, 7] } });
    const lines = buildCsv(hostile, ['=cmd|calc']).split('\r\n');
    expect(lines[0]).toBe("time_utc,'=cmd|calc avg,'=cmd|calc min,'=cmd|calc max");
    expect(lines[1]).toBe('2026-01-01T10:00:00.000Z,-5,-6,-4');
  });

  it('quotes a key that holds a comma or a quote', () => {
    const odd = dataset({ 'a,"b': { avg: [1, 2], min: [1, 2], max: [1, 2] } });
    expect(buildCsv(odd, ['a,"b']).split('\r\n')[0]).toBe(
      'time_utc,"a,""b avg","a,""b min","a,""b max"',
    );
  });
});

describe('safeFileName', () => {
  it('keeps a plain name and adds the extension', () => {
    expect(safeFileName('vezha-metrics-web-01_2026-01-01', 'csv')).toBe('vezha-metrics-web-01_2026-01-01.csv');
  });

  it('replaces path separators, spaces and control characters, and a leading dot', () => {
    expect(safeFileName('../../etc/passwd', 'csv')).toBe('etc_passwd.csv');
    expect(safeFileName('my server (prod)', 'csv')).toBe('my_server_prod_.csv');
    expect(safeFileName('.hidden', 'csv')).toBe('hidden.csv');
    expect(safeFileName('a\u0000b\nc', 'csv')).toBe('a_b_c.csv');
  });

  it('bounds the length and falls back to a default name', () => {
    expect(safeFileName('a'.repeat(500), 'csv').length).toBe(84);
    expect(safeFileName('', 'csv')).toBe('metrics.csv');
    expect(safeFileName('???', 'csv')).toBe('metrics.csv');
  });
});

describe('downloadTextFile', () => {
  let created: Blob | null;
  let clicked: HTMLAnchorElement | null;
  let revoke: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    created = null;
    clicked = null;
    revoke = vi.fn();
    vi.useFakeTimers();
    vi.stubGlobal('URL', {
      createObjectURL: (blob: Blob) => {
        created = blob;
        return 'blob:test';
      },
      revokeObjectURL: revoke,
    });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      clicked = this;
    });
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('offers the text as a named CSV file and revokes the object URL afterwards', () => {
    downloadTextFile('out.csv', 'a,b\r\n1,2\r\n');
    expect(clicked?.download).toBe('out.csv');
    expect(clicked?.href).toBe('blob:test');
    expect(created?.type).toBe('text/csv;charset=utf-8');
    expect(created?.size).toBe('a,b\r\n1,2\r\n'.length);
    expect(revoke).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1000);
    expect(revoke).toHaveBeenCalledWith('blob:test');
  });

  it('leaves no link behind in the page', () => {
    downloadTextFile('out.csv', 'x');
    expect(document.querySelector('a[download]')).toBeNull();
  });
});
