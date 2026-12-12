import { Component, DestroyRef, OnInit, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzTabsModule } from 'ng-zorro-antd/tabs';
import { NzAlertModule } from 'ng-zorro-antd/alert';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { TranslateModule } from '@ngx-translate/core';
import { Subscription } from 'rxjs';
import {
  AGENT_PLATFORMS,
  AGENT_RELEASE_SOURCE,
  type AgentPlatform,
  type AgentRelease,
} from '../../core/api/agent-releases.service';
import { grpcEndpoint } from '../../core/utils/grpc-endpoint';
import { LoadingSpinnerComponent } from '../../shared/components';
import { AgentPlatformPanelComponent } from './agent-platform-panel/agent-platform-panel.component';

type LoadState = 'loading' | 'ready' | 'failed';

const PLATFORM_ICON: Readonly<Record<AgentPlatform, string>> = {
  linux: 'linux',
  macos: 'apple',
  windows: 'windows',
};

const PLATFORM_NAME: Readonly<Record<AgentPlatform, string>> = {
  linux: 'Linux',
  macos: 'macOS',
  windows: 'Windows',
};

/** What the page shows for one platform: the releases the server really has (possibly none). */
interface PlatformGroup {
  platform: AgentPlatform;
  name: string;
  icon: string;
  releases: AgentRelease[];
}

/**
 * The Install Agent page. VEZHA-208 E-UX1 (e2e finding 8): it offers only the downloads the server
 * really has (asked of the release source, `AGENT_RELEASE_SOURCE`, never a list of its own), says
 * "not available" for a platform without one, and shows the agent's current enrolment command. The
 * platform tabs are built from the releases, so a release list from another source (the future public
 * agent releases) fills the same page.
 */
@Component({
  selector: 'app-agent',
  standalone: true,
  imports: [
    NzCardModule,
    NzButtonModule,
    NzIconModule,
    NzTabsModule,
    NzAlertModule,
    NzTagModule,
    TranslateModule,
    LoadingSpinnerComponent,
    AgentPlatformPanelComponent,
  ],
  templateUrl: './agent.component.html',
  styleUrl: './agent.component.scss',
})
export class AgentComponent implements OnInit {
  private readonly source = inject(AGENT_RELEASE_SOURCE);
  private readonly destroyRef = inject(DestroyRef);
  private request: Subscription | null = null;

  readonly state = signal<LoadState>('loading');
  readonly releases = signal<AgentRelease[]>([]);
  readonly detectedPlatform = signal<AgentPlatform>(this.detectPlatform());
  readonly grpcEndpoint = signal(grpcEndpoint());

  /** One group per platform tab, always all of them: a platform without a release says so. */
  readonly groups = computed<PlatformGroup[]>(() =>
    AGENT_PLATFORMS.map((platform) => ({
      platform,
      name: PLATFORM_NAME[platform],
      icon: PLATFORM_ICON[platform],
      releases: this.releases().filter((release) => release.platform === platform),
    })),
  );

  /** The group of the platform the browser runs on. */
  readonly detected = computed(() => this.groups().find((g) => g.platform === this.detectedPlatform()) ?? null);

  readonly noneAtAll = computed(() => this.state() === 'ready' && this.releases().length === 0);

  ngOnInit(): void {
    this.load();
  }

  load(): void {
    this.request?.unsubscribe();
    this.state.set('loading');
    this.request = this.source
      .list()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (releases) => {
          this.releases.set(releases);
          this.state.set('ready');
        },
        error: () => {
          this.releases.set([]);
          this.state.set('failed');
        },
      });
  }

  /** `Mac` before `win`: a Mac user agent says "Macintosh" and no "win", a Windows one says "Windows". */
  private detectPlatform(): AgentPlatform {
    const ua = navigator.userAgent.toLowerCase();
    if (ua.includes('win')) return 'windows';
    if (ua.includes('mac')) return 'macos';
    return 'linux';
  }
}
