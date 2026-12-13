import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import {
  AGENT_RELEASE_SOURCE,
  ServerDownloadsSource,
  parseAgentFilename,
  releaseLabel,
  releasesOfManifest,
} from './agent-releases.service';

/**
 * VEZHA-208 E-UX1 (e2e finding 8): the Install Agent page offers only what the server really has.
 * Planted failures: list a file that is not in the manifest; trust a malformed row; fall back to a
 * fixed list when the manifest is empty.
 */
describe('parseAgentFilename', () => {
  it('reads platform and architecture of the four files this server may serve', () => {
    expect(parseAgentFilename('vezha-agent-linux-musl-x86_64')).toEqual({ platform: 'linux', arch: 'x86_64' });
    expect(parseAgentFilename('vezha-agent-macos-aarch64')).toEqual({ platform: 'macos', arch: 'aarch64' });
    expect(parseAgentFilename('vezha-agent-macos-x86_64')).toEqual({ platform: 'macos', arch: 'x86_64' });
    expect(parseAgentFilename('vezha-agent-windows-x86_64.exe')).toEqual({ platform: 'windows', arch: 'x86_64' });
  });

  it('is open to the next architecture and libc of a release list (data-driven, not a table)', () => {
    expect(parseAgentFilename('vezha-agent-linux-musl-aarch64')).toEqual({ platform: 'linux', arch: 'aarch64' });
    expect(parseAgentFilename('vezha-agent-linux-gnu-riscv64')).toEqual({ platform: 'linux', arch: 'riscv64' });
    expect(parseAgentFilename('vezha-agent-windows-aarch64.exe')).toEqual({ platform: 'windows', arch: 'aarch64' });
  });

  it('refuses everything that is not an agent binary name', () => {
    for (const name of ['', 'manifest.json', 'evil.exe', '../vezha-agent-linux-x86_64', 'vezha-agent-freebsd-x86_64', 'vezha-agent-linux-', 'vezha-agent-linux-x86_64.sh', 'vezha-agent-linux-x86_64/..']) {
      expect(parseAgentFilename(name), name).toBeNull();
    }
  });
});

describe('releaseLabel', () => {
  it('names the Mac builds the way a person knows them', () => {
    expect(releaseLabel('macos', 'aarch64')).toBe('macOS Apple Silicon');
    expect(releaseLabel('macos', 'x86_64')).toBe('macOS Intel');
    expect(releaseLabel('linux', 'x86_64')).toBe('Linux x86_64');
    expect(releaseLabel('windows', 'aarch64')).toBe('Windows aarch64');
  });
});

describe('releasesOfManifest', () => {
  it('turns the manifest into releases with the url of the file', () => {
    const releases = releasesOfManifest({
      artifacts: [
        { filename: 'vezha-agent-linux-musl-x86_64', size: 1234 },
        { filename: 'vezha-agent-windows-x86_64.exe', size: 0 },
      ],
    });
    expect(releases).toEqual([
      {
        platform: 'linux',
        arch: 'x86_64',
        filename: 'vezha-agent-linux-musl-x86_64',
        url: '/api/downloads/vezha-agent-linux-musl-x86_64',
        size: 1234,
        label: 'Linux x86_64',
      },
      {
        platform: 'windows',
        arch: 'x86_64',
        filename: 'vezha-agent-windows-x86_64.exe',
        url: '/api/downloads/vezha-agent-windows-x86_64.exe',
        size: 0,
        label: 'Windows x86_64',
      },
    ]);
  });

  it('an empty manifest offers nothing: no fallback list', () => {
    expect(releasesOfManifest({ artifacts: [] })).toEqual([]);
  });

  it('a manifest that is not the expected shape offers nothing', () => {
    for (const bad of [null, undefined, 42, 'x', [], {}, { artifacts: 'x' }, { artifacts: {} }]) {
      expect(releasesOfManifest(bad), JSON.stringify(bad)).toEqual([]);
    }
  });

  it('drops a row that is not an agent binary and a repeated row, keeps the rest; a bad size is null', () => {
    const releases = releasesOfManifest({
      artifacts: [
        null,
        42,
        { filename: 7 },
        { filename: 'evil.exe', size: 1 },
        { filename: 'vezha-agent-macos-aarch64', size: -5 },
        { filename: 'vezha-agent-macos-aarch64', size: 99 },
        { filename: 'vezha-agent-macos-x86_64', size: 'big' },
      ],
    });
    expect(releases.map((r) => [r.filename, r.size])).toEqual([
      ['vezha-agent-macos-aarch64', null],
      ['vezha-agent-macos-x86_64', null],
    ]);
  });

  it('builds the url on the base it is given (another source, another origin)', () => {
    const [release] = releasesOfManifest({ artifacts: [{ filename: 'vezha-agent-linux-musl-x86_64' }] }, 'https://releases.example/agent');
    expect(release.url).toBe('https://releases.example/agent/vezha-agent-linux-musl-x86_64');
  });
});

describe('ServerDownloadsSource', () => {
  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [provideZonelessChangeDetection(), provideHttpClient(), provideHttpClientTesting()],
    });
  });

  it('asks the manifest of this server, not a fixed list, and is the default source', () => {
    expect(TestBed.inject(AGENT_RELEASE_SOURCE)).toBeInstanceOf(ServerDownloadsSource);
    const http = TestBed.inject(HttpTestingController);
    let got: unknown = null;
    TestBed.inject(ServerDownloadsSource)
      .list()
      .subscribe((r) => (got = r));
    const req = http.expectOne('/api/downloads/manifest.json');
    expect(req.request.method).toBe('GET');
    req.flush({ artifacts: [{ filename: 'vezha-agent-macos-aarch64', size: 5 }] });
    expect(got).toEqual([
      {
        platform: 'macos',
        arch: 'aarch64',
        filename: 'vezha-agent-macos-aarch64',
        url: '/api/downloads/vezha-agent-macos-aarch64',
        size: 5,
        label: 'macOS Apple Silicon',
      },
    ]);
    http.verify();
  });

  it('a failed request is an error (the page says so), not an empty list', () => {
    const http = TestBed.inject(HttpTestingController);
    let failed = false;
    TestBed.inject(ServerDownloadsSource)
      .list()
      .subscribe({ error: () => (failed = true) });
    http.expectOne('/api/downloads/manifest.json').flush('x', { status: 500, statusText: 'err' });
    expect(failed).toBe(true);
  });
});
