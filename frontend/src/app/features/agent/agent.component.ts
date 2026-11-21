import { Component, signal, computed } from '@angular/core';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzTabsModule } from 'ng-zorro-antd/tabs';
import { NzAlertModule } from 'ng-zorro-antd/alert';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { TranslateModule } from '@ngx-translate/core';
import { NzMessageService } from 'ng-zorro-antd/message';
import { inject } from '@angular/core';
import { grpcEndpoint } from '../../core/utils/grpc-endpoint';

interface AgentDownload {
  platform: string;
  arch: string;
  filename: string;
  icon: string;
  label: string;
}

const DOWNLOADS_BASE = '/api/downloads';

const AGENT_DOWNLOADS: AgentDownload[] = [
  {
    platform: 'linux',
    arch: 'x86_64',
    filename: 'vezha-agent-linux-musl-x86_64',
    icon: 'linux',
    label: 'Linux x86_64',
  },
  {
    platform: 'macos',
    arch: 'aarch64',
    filename: 'vezha-agent-macos-aarch64',
    icon: 'apple',
    label: 'macOS Apple Silicon',
  },
  {
    platform: 'macos',
    arch: 'x86_64',
    filename: 'vezha-agent-macos-x86_64',
    icon: 'apple',
    label: 'macOS Intel',
  },
  {
    platform: 'windows',
    arch: 'x86_64',
    filename: 'vezha-agent-windows-x86_64.exe',
    icon: 'windows',
    label: 'Windows x86_64',
  },
];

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
  ],
  templateUrl: './agent.component.html',
  styleUrl: './agent.component.scss',
})
export class AgentComponent {
  private readonly message = inject(NzMessageService);

  readonly downloads = signal(AGENT_DOWNLOADS);
  readonly detectedPlatform = signal(this.detectPlatform());
  readonly grpcEndpoint = signal(grpcEndpoint());

  readonly recommended = computed(() =>
    AGENT_DOWNLOADS.find(
      (d) => d.platform === this.detectedPlatform(),
    ),
  );

  downloadUrl(d: AgentDownload): string {
    return `${DOWNLOADS_BASE}/${d.filename}`;
  }

  copyToClipboard(text: string): void {
    navigator.clipboard.writeText(text);
    this.message.success('Copied to clipboard');
  }

  linuxInstallCmd(): string {
    const url = `${window.location.origin}${DOWNLOADS_BASE}/vezha-agent-linux-musl-x86_64`;
    return [
      `curl -LO ${url}`,
      'chmod +x vezha-agent-linux-musl-x86_64',
      'sudo mv vezha-agent-linux-musl-x86_64 /usr/local/bin/vezha-agent',
    ].join('\n');
  }

  macosInstallCmd(): string {
    const url = `${window.location.origin}${DOWNLOADS_BASE}/vezha-agent-macos-aarch64`;
    return [
      `curl -LO ${url}`,
      'chmod +x vezha-agent-macos-aarch64',
      'sudo mv vezha-agent-macos-aarch64 /usr/local/bin/vezha-agent',
    ].join('\n');
  }

  windowsInstallCmd(): string {
    const url = `${window.location.origin}${DOWNLOADS_BASE}/vezha-agent-windows-x86_64.exe`;
    return [
      `Invoke-WebRequest -Uri ${url} -OutFile vezha-agent.exe`,
    ].join('\n');
  }

  enrollCmd(): string {
    return [
      'vezha-agent join \\',
      '  --cluster-id <CLUSTER_ID> \\',
      '  --otp <OTP> \\',
      `  --endpoint ${this.grpcEndpoint()} \\`,
      `  --ingress-endpoint ${this.grpcEndpoint()}`,
    ].join('\n');
  }

  serviceCmd(): string {
    return [
      'sudo vezha-agent install',
      'sudo vezha-agent run',
    ].join('\n');
  }

  private detectPlatform(): string {
    const ua = navigator.userAgent.toLowerCase();
    if (ua.includes('win')) return 'windows';
    if (ua.includes('mac')) return 'macos';
    return 'linux';
  }
}
