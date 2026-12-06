import { Component, computed, inject, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { TranslateModule } from '@ngx-translate/core';
import { AuthService } from '../../../core/auth/auth.service';
import type { Server } from '../../../core/models/server.model';
import { ingestKindOf, type IngestKind } from '../../../core/utils/server-ingest';

const COLOURS: Readonly<Record<IngestKind, string>> = {
  ingesting: 'green',
  licenceRequired: 'orange',
  ownerBlocked: 'red',
  unknown: 'default',
  platformPaused: 'red',
  ignored: 'orange',
};

/**
 * VEZHA-208 E-UX1: the one place that says whether a server's telemetry is being taken. A server
 * without a licence is online but its agent sends nothing; this tag says "Licence required - not
 * ingesting" instead of a green "Active", and (when asked) links to where a licence is dealt with:
 * the platform admin's licence page of the server, or the server's own page for everyone else.
 */
@Component({
  selector: 'app-ingest-state',
  standalone: true,
  imports: [NzTagModule, NzIconModule, RouterLink, TranslateModule],
  templateUrl: './ingest-state.component.html',
  styleUrl: './ingest-state.component.scss',
})
export class IngestStateComponent {
  private readonly auth = inject(AuthService);

  readonly server = input.required<Server>();
  /** Show the link to the licences next to a "licence required" tag. */
  readonly showLink = input(false);

  readonly kind = computed(() => ingestKindOf(this.server()));
  readonly colour = computed(() => COLOURS[this.kind()]);

  /** Router commands of the licences of this server: the admin page for a platform admin, the
   *  server's own page (which lists its licence assignments) for everyone else. */
  readonly licencesLink = computed<readonly string[]>(() => {
    const s = this.server();
    return this.auth.isPlatformAdmin()
      ? ['/admin/servers', s.id, 'licenses']
      : ['/clusters', s.clusterId, 'servers', s.id];
  });
}
