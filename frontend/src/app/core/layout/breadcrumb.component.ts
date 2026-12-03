import { Component, inject, signal, OnInit, OnDestroy } from '@angular/core';
import { Router, NavigationEnd, ActivatedRoute } from '@angular/router';
import { NzBreadCrumbModule } from 'ng-zorro-antd/breadcrumb';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { RouterLink } from '@angular/router';
import { TranslateService, TranslateModule } from '@ngx-translate/core';
import { Subscription } from 'rxjs';
import { filter } from 'rxjs/operators';
import { ClusterService } from '../api/cluster.service';
import { ServerService } from '../api/server.service';

export interface BreadcrumbItem {
  label: string;
  path: string | null;
}

/**
 * URL-driven breadcrumb. The trail always mirrors the current URL
 * instead of showing a hand-authored string per route:
 *
 *   /clusters/ABC                      → Clusters > <Cluster name>
 *   /clusters/ABC/servers              → Clusters > <Cluster name> > Servers
 *   /clusters/ABC/servers/S            → Clusters > <Cluster name> > Servers > <Server name>
 *   /clusters/ABC/servers/S/integrity  → …                                   > Integrity
 *   /clusters/ABC/incidents            → Clusters > <Cluster name> > Incidents
 *   /clusters/ABC/incidents/I          → …                                   > Incident <short-id>
 *
 * Cluster + server names are fetched lazily and memoised so a rapid
 * click-through doesn't fire the same GET twice. The route `data`
 * fallback (the old `breadcrumb` / `parents` form) still drives pages
 * that live outside the /clusters tree (Alert Rules, Notifications,
 * Admin …).
 */
@Component({
  selector: 'app-breadcrumb',
  standalone: true,
  imports: [NzBreadCrumbModule, NzIconModule, RouterLink, TranslateModule],
  templateUrl: './breadcrumb.component.html',
  styleUrl: './breadcrumb.component.scss',
})
export class BreadcrumbComponent implements OnInit, OnDestroy {
  private readonly router = inject(Router);
  private readonly activatedRoute = inject(ActivatedRoute);
  private readonly translate = inject(TranslateService);
  private readonly clusterService = inject(ClusterService);
  private readonly serverService = inject(ServerService);
  private subscription: Subscription | null = null;

  readonly items = signal<BreadcrumbItem[]>([]);

  // In-memory caches keyed by id. These are page-lifetime (breadcrumb
  // is a singleton on the layout) and invalidated only on reload —
  // good enough for a "what's the name of this cluster" lookup.
  private readonly clusterNameCache = new Map<string, string>();
  private readonly serverNameCache = new Map<string, string>();
  private readonly inflightClusters = new Map<string, Promise<string>>();
  private readonly inflightServers = new Map<string, Promise<string>>();

  ngOnInit(): void {
    void this.updateBreadcrumbs();
    this.subscription = this.router.events
      .pipe(filter((e) => e instanceof NavigationEnd))
      .subscribe(() => void this.updateBreadcrumbs());
  }

  ngOnDestroy(): void {
    this.subscription?.unsubscribe();
  }

  private async updateBreadcrumbs(): Promise<void> {
    const url = this.router.url.split('?')[0].split('#')[0];
    const parts = url.split('/').filter((s) => s.length > 0);

    // `/clusters/...` — build dynamically with live cluster/server
    // names so the trail matches the URL the user is looking at.
    if (parts[0] === 'clusters') {
      const crumbs = await this.buildClusterTree(parts);
      this.items.set(crumbs);
      return;
    }

    // Everything else: fall back to the route-data approach so we
    // don't regress pages like /alert-rules, /admin/*, /notifications.
    this.items.set(this.buildFromRouteData());
  }

  private async buildClusterTree(parts: string[]): Promise<BreadcrumbItem[]> {
    const crumbs: BreadcrumbItem[] = [
      { label: this.t('breadcrumb.clusters', 'Clusters'), path: '/clusters' },
    ];

    // /clusters
    if (parts.length === 1) {
      crumbs[0] = { ...crumbs[0], path: null };
      return crumbs;
    }

    // /clusters/:clusterId…
    const clusterId = parts[1];
    const clusterName = await this.resolveClusterName(clusterId);
    const clusterPath = `/clusters/${clusterId}`;
    crumbs.push({ label: clusterName, path: clusterPath });

    // /clusters/:clusterId  (bare cluster detail page)
    if (parts.length === 2) {
      crumbs[crumbs.length - 1] = { label: clusterName, path: null };
      return crumbs;
    }

    const section = parts[2];

    // /clusters/:clusterId/servers…
    if (section === 'servers') {
      const serversPath = `${clusterPath}/servers`;
      crumbs.push({ label: this.t('breadcrumb.servers', 'Servers'), path: serversPath });

      if (parts.length === 3) {
        crumbs[crumbs.length - 1] = { ...crumbs[crumbs.length - 1], path: null };
        return crumbs;
      }

      const serverId = parts[3];
      const serverName = await this.resolveServerName(clusterId, serverId);
      const serverPath = `${serversPath}/${serverId}`;
      crumbs.push({ label: serverName, path: serverPath });

      if (parts.length === 4) {
        crumbs[crumbs.length - 1] = { label: serverName, path: null };
        return crumbs;
      }

      // Tool slug → human label. Keep this table right here rather
      // than scanning route data — it's faster and less coupled.
      const tool = parts[4];
      const toolLabel = this.toolLabel(tool);
      crumbs.push({ label: toolLabel, path: null });
      return crumbs;
    }

    // /clusters/:clusterId/incidents…
    if (section === 'incidents') {
      const incidentsPath = `${clusterPath}/incidents`;
      crumbs.push({
        label: this.t('breadcrumb.incidents', 'Incidents'),
        path: parts.length === 3 ? null : incidentsPath,
      });
      if (parts.length >= 4) {
        const incidentId = parts[3];
        const label = this.t('breadcrumb.incident', 'Incident') + ' ' + shortId(incidentId);
        crumbs.push({ label, path: null });
      }
      return crumbs;
    }

    // /clusters/:clusterId/audit
    if (section === 'audit') {
      crumbs.push({ label: this.t('breadcrumb.audit', 'Audit Log'), path: null });
      return crumbs;
    }

    // /clusters/:clusterId/notification-channels (VEZHA-208 S7c)
    if (section === 'notification-channels') {
      crumbs.push({
        label: this.t('breadcrumb.notificationChannels', 'Notification Channels'),
        path: null,
      });
      return crumbs;
    }

    // Unknown sub-section — let the last segment speak for itself.
    crumbs.push({ label: humanise(section), path: null });
    return crumbs;
  }

  /** Fallback for non-/clusters routes. Keeps the historical
   *  `breadcrumb` / `parents` route-data contract. */
  private buildFromRouteData(): BreadcrumbItem[] {
    let route = this.activatedRoute;
    while (route.firstChild) route = route.firstChild;

    const data = route.snapshot.data;
    const breadcrumb = data['breadcrumb'] as string | undefined;
    const parents = data['parents'] as
      | { label: string; path: string }[]
      | undefined;
    const parent = data['parent'] as
      | { label: string; path: string }
      | undefined;

    if (!breadcrumb) return [];

    const params = route.snapshot.params;
    const crumbs: BreadcrumbItem[] = [];
    if (parents) {
      for (const p of parents) {
        crumbs.push({ label: p.label, path: this.resolvePath(p.path, params) });
      }
    } else if (parent) {
      crumbs.push({ label: parent.label, path: this.resolvePath(parent.path, params) });
    }
    crumbs.push({ label: breadcrumb, path: null });
    return crumbs;
  }

  private resolvePath(template: string, params: Record<string, string>): string {
    return template.replace(/:([a-zA-Z_]+)/g, (_, key) => {
      return params[key] ?? `:${key}`;
    });
  }

  // ── Name lookup with de-dup ──

  private async resolveClusterName(id: string): Promise<string> {
    const cached = this.clusterNameCache.get(id);
    if (cached) return cached;
    const inflight = this.inflightClusters.get(id);
    if (inflight) return inflight;

    const promise = new Promise<string>((resolve) => {
      this.clusterService.getById(id).subscribe({
        next: (c) => {
          const name = c?.name?.trim() || shortId(id);
          this.clusterNameCache.set(id, name);
          resolve(name);
        },
        // On error fall back to the short id rather than leaving the
        // crumb blank. The user still gets a clickable trail.
        error: () => resolve(shortId(id)),
      });
    }).finally(() => {
      this.inflightClusters.delete(id);
    });
    this.inflightClusters.set(id, promise);
    return promise;
  }

  private async resolveServerName(clusterId: string, serverId: string): Promise<string> {
    const key = `${clusterId}/${serverId}`;
    const cached = this.serverNameCache.get(key);
    if (cached) return cached;
    const inflight = this.inflightServers.get(key);
    if (inflight) return inflight;

    const promise = new Promise<string>((resolve) => {
      this.serverService.getById(clusterId, serverId).subscribe({
        next: (s) => {
          const name = (s.alias || s.name || s.hostname || '').trim() || shortId(serverId);
          this.serverNameCache.set(key, name);
          resolve(name);
        },
        error: () => resolve(shortId(serverId)),
      });
    }).finally(() => {
      this.inflightServers.delete(key);
    });
    this.inflightServers.set(key, promise);
    return promise;
  }

  private toolLabel(slug: string): string {
    const key = `breadcrumb.tool.${slug}`;
    // Translate if key exists; otherwise humanise the slug so e.g.
    // `docker-exec` → `Docker exec`.
    const translated = this.translate.instant(key);
    return translated && translated !== key ? translated : humanise(slug);
  }

  private t(key: string, fallback: string): string {
    const translated = this.translate.instant(key);
    return translated && translated !== key ? translated : fallback;
  }
}

function humanise(slug: string): string {
  if (!slug) return '';
  const words = slug.replace(/[-_]+/g, ' ').trim();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

function shortId(id: string): string {
  // UUIDs → 8-char prefix; anything shorter is shown verbatim.
  return id.length > 10 ? id.slice(0, 8) : id;
}
