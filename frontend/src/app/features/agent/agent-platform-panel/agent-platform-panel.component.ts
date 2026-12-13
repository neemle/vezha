import { Component, computed, inject, input } from '@angular/core';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzMessageService } from 'ng-zorro-antd/message';
import { TranslateModule } from '@ngx-translate/core';
import type { AgentPlatform, AgentRelease } from '../../../core/api/agent-releases.service';
import {
  enrolmentCommand,
  installCommand,
  serviceCommand,
  type ShellKind,
} from '../../../core/utils/enrolment-command';

/** One command of the panel: a step heading, the text, and what the Copy button copies (the same text). */
interface PanelCommand {
  /** Heading of a release when the platform has several (an architecture each). */
  label: string;
  text: string;
}

/**
 * VEZHA-208 E-UX1: the instructions of ONE platform tab of the Agent page, built from the releases
 * the server really has. With a release the download step shows its install commands (one block per
 * architecture); without one it says so, and the enrolment and service steps (which only need the
 * agent binary, wherever it came from) stay. The enrolment command is the agent's current one (the
 * code in `VEZHA_OTP`, never `--otp`), with `<CLUSTER_ID>` and `<OTP>` placeholders: the page has no
 * cluster and no code, the Servers page shows the same command filled in.
 */
@Component({
  selector: 'app-agent-platform-panel',
  standalone: true,
  imports: [NzButtonModule, NzIconModule, TranslateModule],
  templateUrl: './agent-platform-panel.component.html',
  styleUrl: './agent-platform-panel.component.scss',
})
export class AgentPlatformPanelComponent {
  private readonly message = inject(NzMessageService);

  readonly platform = input.required<AgentPlatform>();
  readonly releases = input.required<readonly AgentRelease[]>();
  readonly endpoint = input.required<string>();
  /** Absolute origin the install commands fetch from (the page's own). */
  readonly origin = input<string>(typeof window === 'undefined' ? '' : window.location.origin);

  readonly shell = computed<ShellKind>(() => (this.platform() === 'windows' ? 'powershell' : 'posix'));

  readonly installCommands = computed<PanelCommand[]>(() =>
    this.releases().map((release) => ({
      label: release.label,
      text: installCommand(this.shell(), `${this.origin()}${release.url}`, release.filename),
    })),
  );

  readonly enrolCommand = computed(() =>
    enrolmentCommand({
      target: { kind: 'join', clusterId: '<CLUSTER_ID>' },
      otp: '<OTP>',
      endpoint: this.endpoint(),
      shell: this.shell(),
    }),
  );

  readonly serviceCommand = computed(() => serviceCommand(this.shell()));

  async copy(text: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(text);
      this.message.success('Copied to clipboard');
    } catch {
      this.message.error('Clipboard access denied');
    }
  }
}
