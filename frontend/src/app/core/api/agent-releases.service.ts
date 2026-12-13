import { Injectable, InjectionToken, inject } from '@angular/core';
import { Observable, map } from 'rxjs';
import { ApiService } from './api.service';

/** The platforms the Agent page has a tab for. */
export type AgentPlatform = 'linux' | 'macos' | 'windows';

export const AGENT_PLATFORMS: readonly AgentPlatform[] = ['linux', 'macos', 'windows'];

/** One agent download that exists: the page offers exactly these, never a list of its own. */
export interface AgentRelease {
  platform: AgentPlatform;
  arch: string;
  filename: string;
  /** Where the file is fetched from (same origin as the page for this server's own downloads). */
  url: string;
  /** Size in bytes, null when the source does not say. */
  size: number | null;
  label: string;
}

/**
 * VEZHA-208 E-UX1 (e2e finding 8): where the Agent page learns which downloads exist. The page used to
 * carry a hard-coded list of four files and offered all of them, including the ones this server does
 * not have (a 404 on click). A source answers with the releases that really exist; this server's own
 * implementation reads the downloads manifest of its API. The future public agent release list (the
 * agent is to be published apart from the server) implements the same interface and is provided
 * through the token, so the page, its platform tabs and its commands do not change.
 */
export interface AgentReleaseSource {
  list(): Observable<AgentRelease[]>;
}

/** The file name pattern of an agent binary: `vezha-agent-<os>[-musl|-gnu]-<arch>[.exe]`. */
const FILENAME_PATTERN = /^vezha-agent-(linux|macos|windows)-(?:(?:musl|gnu)-)?([a-z0-9_]+?)(?:\.exe)?$/;

const PLATFORM_LABEL: Readonly<Record<AgentPlatform, string>> = {
  linux: 'Linux',
  macos: 'macOS',
  windows: 'Windows',
};

/** Platform and architecture of an agent file name, null for a name that is not an agent binary. */
export function parseAgentFilename(filename: string): { platform: AgentPlatform; arch: string } | null {
  const match = FILENAME_PATTERN.exec(filename);
  if (match === null) return null;
  return { platform: match[1] as AgentPlatform, arch: match[2] };
}

/** The name an operator knows the build by (an Apple Silicon Mac is `aarch64` in the file name). */
export function releaseLabel(platform: AgentPlatform, arch: string): string {
  if (platform === 'macos' && arch === 'aarch64') return 'macOS Apple Silicon';
  if (platform === 'macos' && arch === 'x86_64') return 'macOS Intel';
  return `${PLATFORM_LABEL[platform]} ${arch}`;
}

/** The base path of this server's downloads. */
export const DOWNLOADS_BASE = '/api/downloads';

/**
 * The releases of a manifest document `{ artifacts: [{ filename, size }] }`. Anything that is not an
 * agent binary name is dropped (the page cannot build a command for it), and so is a malformed row:
 * a manifest that is not what it should be offers nothing rather than something that may 404.
 */
export function releasesOfManifest(manifest: unknown, base: string = DOWNLOADS_BASE): AgentRelease[] {
  const artifacts = (manifest as { artifacts?: unknown } | null)?.artifacts;
  if (!Array.isArray(artifacts)) return [];
  const releases: AgentRelease[] = [];
  const seen = new Set<string>();
  for (const row of artifacts) {
    const filename = (row as { filename?: unknown } | null)?.filename;
    if (typeof filename !== 'string' || seen.has(filename)) continue;
    const parsed = parseAgentFilename(filename);
    if (parsed === null) continue;
    seen.add(filename);
    const size = (row as { size?: unknown }).size;
    releases.push({
      ...parsed,
      filename,
      url: `${base}/${filename}`,
      size: typeof size === 'number' && Number.isFinite(size) && size >= 0 ? size : null,
      label: releaseLabel(parsed.platform, parsed.arch),
    });
  }
  return releases;
}

/** This server's own downloads: the manifest its API serves next to the files. */
@Injectable({ providedIn: 'root' })
export class ServerDownloadsSource implements AgentReleaseSource {
  private readonly api = inject(ApiService);

  list(): Observable<AgentRelease[]> {
    return this.api
      .get<unknown>(`${DOWNLOADS_BASE}/manifest.json`)
      .pipe(map((manifest) => releasesOfManifest(manifest)));
  }
}

/** Where the Agent page gets its releases; replace the provider to feed it from another list. */
export const AGENT_RELEASE_SOURCE = new InjectionToken<AgentReleaseSource>('AGENT_RELEASE_SOURCE', {
  providedIn: 'root',
  factory: () => inject(ServerDownloadsSource),
});
