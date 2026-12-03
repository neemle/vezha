import { Routes } from '@angular/router';
import { authGuard } from './core/auth/auth.guard';
import { adminGuard } from './core/auth/admin.guard';

export const routes: Routes = [
  {
    path: '',
    redirectTo: 'dashboard',
    pathMatch: 'full',
  },
  {
    path: 'auth/login',
    loadComponent: () =>
      import('./features/auth/login.component').then((m) => m.LoginComponent),
    data: { breadcrumb: 'Login' },
  },
  {
    path: 'auth/register',
    loadComponent: () =>
      import('./features/auth/register.component').then(
        (m) => m.RegisterComponent,
      ),
    data: { breadcrumb: 'Register' },
  },
  {
    path: 'auth/callback',
    loadComponent: () =>
      import('./features/auth/callback.component').then(
        (m) => m.AuthCallbackComponent,
      ),
    data: { breadcrumb: 'Callback' },
  },
  {
    path: 'dashboard',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/dashboard/dashboard.component').then(
        (m) => m.DashboardComponent,
      ),
    data: { breadcrumb: 'Dashboard' },
  },
  {
    path: 'clusters',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/clusters/cluster-list.component').then(
        (m) => m.ClusterListComponent,
      ),
    data: { breadcrumb: 'Clusters' },
  },
  {
    path: 'clusters/:id',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/clusters/cluster-detail.component').then(
        (m) => m.ClusterDetailComponent,
      ),
    data: {
      breadcrumb: 'Cluster Details',
      parents: [
        { label: 'Clusters', path: '/clusters' },
      ],
    },
  },
  {
    path: 'clusters/:id/servers',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/servers/server-list.component').then(
        (m) => m.ServerListComponent,
      ),
    data: {
      breadcrumb: 'Servers',
      parents: [
        { label: 'Clusters', path: '/clusters' },
      ],
    },
  },
  {
    path: 'clusters/:clusterId/servers/:id',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/servers/server-detail.component').then(
        (m) => m.ServerDetailComponent,
      ),
    data: {
      breadcrumb: 'Server Details',
      parents: [
        { label: 'Clusters', path: '/clusters' },
        { label: 'Servers', path: '/clusters/:clusterId/servers' },
      ],
    },
  },
  {
    path: 'clusters/:clusterId/servers/:serverId/live-view',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/live-view/live-view.component').then(
        (m) => m.LiveViewComponent,
      ),
    data: {
      breadcrumb: 'Live View',
      parents: [
        { label: 'Clusters', path: '/clusters' },
        { label: 'Servers', path: '/clusters/:clusterId/servers' },
      ],
    },
  },
  {
    path: 'clusters/:clusterId/servers/:serverId/historical',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/historical-view/historical-view.component').then(
        (m) => m.HistoricalViewComponent,
      ),
    data: {
      breadcrumb: 'Historical View',
      parents: [
        { label: 'Clusters', path: '/clusters' },
        { label: 'Servers', path: '/clusters/:clusterId/servers' },
      ],
    },
  },
  {
    path: 'clusters/:clusterId/servers/:serverId/explorer',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/metric-explorer/metric-explorer.component').then(
        (m) => m.MetricExplorerComponent,
      ),
    data: {
      breadcrumb: 'Metric Explorer',
      parents: [
        { label: 'Clusters', path: '/clusters' },
        { label: 'Servers', path: '/clusters/:clusterId/servers' },
      ],
    },
  },
  {
    // The explorer without a server: the page asks for a cluster and a server first.
    path: 'explorer',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/metric-explorer/metric-explorer.component').then(
        (m) => m.MetricExplorerComponent,
      ),
    data: { breadcrumb: 'Metric Explorer' },
  },
  {
    path: 'clusters/:clusterId/servers/:serverId/terminal',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/terminal/terminal.component').then(
        (m) => m.TerminalComponent,
      ),
    data: {
      breadcrumb: 'Terminal',
      parents: [
        { label: 'Clusters', path: '/clusters' },
        { label: 'Servers', path: '/clusters/:clusterId/servers' },
      ],
    },
  },
  {
    path: 'clusters/:clusterId/servers/:serverId/vnc',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/vnc/vnc.component').then((m) => m.VncComponent),
    data: {
      breadcrumb: 'Remote Desktop',
      parents: [
        { label: 'Clusters', path: '/clusters' },
        { label: 'Servers', path: '/clusters/:clusterId/servers' },
      ],
    },
  },
  {
    path: 'clusters/:clusterId/servers/:serverId/processes',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/processes/process-list.component').then(
        (m) => m.ProcessListComponent,
      ),
    data: {
      breadcrumb: 'Processes',
      parents: [
        { label: 'Clusters', path: '/clusters' },
        { label: 'Servers', path: '/clusters/:clusterId/servers' },
      ],
    },
  },
  {
    path: 'clusters/:clusterId/servers/:serverId/services',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/services/service-list.component').then(
        (m) => m.ServiceListComponent,
      ),
    data: {
      breadcrumb: 'Services',
      parents: [
        { label: 'Clusters', path: '/clusters' },
        { label: 'Servers', path: '/clusters/:clusterId/servers' },
      ],
    },
  },
  {
    path: 'clusters/:clusterId/servers/:serverId/containers',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/containers/container-list.component').then(
        (m) => m.ContainerListComponent,
      ),
    data: {
      breadcrumb: 'Containers',
      parents: [
        { label: 'Clusters', path: '/clusters' },
        { label: 'Servers', path: '/clusters/:clusterId/servers' },
      ],
    },
  },
  {
    path: 'clusters/:clusterId/servers/:serverId/web-stats',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/web-stats/web-stats.component').then(
        (m) => m.WebStatsComponent,
      ),
    data: {
      breadcrumb: 'Web Stats',
      parents: [
        { label: 'Clusters', path: '/clusters' },
        { label: 'Servers', path: '/clusters/:clusterId/servers' },
      ],
    },
  },
  {
    path: 'clusters/:clusterId/servers/:serverId/stream-web',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/stream-web/stream-web.component').then(
        (m) => m.StreamWebComponent,
      ),
    data: {
      breadcrumb: 'Stream Web',
      parents: [
        { label: 'Clusters', path: '/clusters' },
        { label: 'Servers', path: '/clusters/:clusterId/servers' },
      ],
    },
  },
  {
    path: 'clusters/:clusterId/servers/:serverId/integrity',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/integrity/integrity.component').then(
        (m) => m.IntegrityComponent,
      ),
    data: {
      breadcrumb: 'Integrity',
      parents: [
        { label: 'Clusters', path: '/clusters' },
        { label: 'Servers', path: '/clusters/:clusterId/servers' },
      ],
    },
  },
  {
    path: 'clusters/:clusterId/servers/:serverId/docker-exec/:containerId',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/containers/container-exec.component').then(
        (m) => m.ContainerExecComponent,
      ),
    data: {
      breadcrumb: 'Docker Exec',
      parents: [
        { label: 'Clusters', path: '/clusters' },
        { label: 'Servers', path: '/clusters/:clusterId/servers' },
      ],
    },
  },
  {
    path: 'alert-rules',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/alert-rules/alert-rule-list.component').then(
        (m) => m.AlertRuleListComponent,
      ),
    data: { breadcrumb: 'Alert Rules' },
  },
  {
    path: 'clusters/:id/incidents',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/incidents/incident-list.component').then(
        (m) => m.IncidentListComponent,
      ),
    data: {
      breadcrumb: 'Incidents',
      parents: [
        { label: 'Clusters', path: '/clusters' },
      ],
    },
  },
  {
    path: 'clusters/:clusterId/incidents/:id',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/incidents/incident-detail.component').then(
        (m) => m.IncidentDetailComponent,
      ),
    data: {
      breadcrumb: 'Incident Details',
      parents: [
        { label: 'Clusters', path: '/clusters' },
        { label: 'Incidents', path: '/clusters/:clusterId/incidents' },
      ],
    },
  },
  {
    path: 'notifications',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/notifications/channel-list.component').then(
        (m) => m.ChannelListComponent,
      ),
    data: { breadcrumb: 'Notifications' },
  },
  {
    // VEZHA-208 S7c: the notification channels OF A CLUSTER (Slack, Teams, PagerDuty, ...). The
    // per-user email / Telegram page stays at `notifications` above.
    path: 'clusters/:clusterId/notification-channels',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/notification-channels/notification-channels.component').then(
        (m) => m.NotificationChannelsComponent,
      ),
    data: {
      breadcrumb: 'Notification Channels',
      parents: [
        { label: 'Clusters', path: '/clusters' },
      ],
    },
  },
  {
    path: 'clusters/:id/audit',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/audit/audit-list.component').then(
        (m) => m.AuditListComponent,
      ),
    data: {
      breadcrumb: 'Audit Log',
      parents: [
        { label: 'Clusters', path: '/clusters' },
      ],
    },
  },
  {
    path: 'admin',
    redirectTo: 'admin/clusters',
    pathMatch: 'full',
  },
  {
    path: 'admin/dashboard',
    canActivate: [authGuard, adminGuard],
    loadComponent: () =>
      import('./features/admin/admin-dashboard.component').then(
        (m) => m.AdminDashboardComponent,
      ),
    data: { breadcrumb: 'Admin Dashboard' },
  },
  {
    path: 'admin/clusters',
    canActivate: [authGuard, adminGuard],
    loadComponent: () =>
      import('./features/admin/admin-clusters.component').then(
        (m) => m.AdminClustersComponent,
      ),
    data: { breadcrumb: 'Admin Clusters' },
  },
  {
    path: 'admin/servers',
    canActivate: [authGuard, adminGuard],
    loadComponent: () =>
      import('./features/admin/admin-servers.component').then(
        (m) => m.AdminServersComponent,
      ),
    data: { breadcrumb: 'Admin Servers' },
  },
  {
    path: 'admin/servers/:serverId/licenses',
    canActivate: [authGuard, adminGuard],
    loadComponent: () =>
      import('./features/admin/admin-server-licenses.component').then(
        (m) => m.AdminServerLicensesComponent,
      ),
    data: {
      breadcrumb: 'Server Licenses',
      parents: [
        { label: 'Admin Servers', path: '/admin/servers' },
      ],
    },
  },
  {
    path: 'admin/customers',
    canActivate: [authGuard, adminGuard],
    loadComponent: () =>
      import('./features/admin/admin-customers.component').then(
        (m) => m.AdminCustomersComponent,
      ),
    data: { breadcrumb: 'Customers' },
  },
  {
    path: 'admin/geo-blocks',
    canActivate: [authGuard, adminGuard],
    loadComponent: () =>
      import('./features/admin/geo-blocks.component').then(
        (m) => m.GeoBlocksComponent,
      ),
    data: { breadcrumb: 'Geo Blocks' },
  },
  {
    path: 'prometheus',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/prometheus/prometheus-config.component').then(
        (m) => m.PrometheusConfigComponent,
      ),
    data: { breadcrumb: 'Prometheus' },
  },
  {
    path: 'agent',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/agent/agent.component').then(
        (m) => m.AgentComponent,
      ),
    data: { breadcrumb: 'Agent' },
  },
  {
    path: 'settings',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/settings/settings.component').then(
        (m) => m.SettingsComponent,
      ),
    data: { breadcrumb: 'Settings' },
  },
  {
    path: '**',
    redirectTo: 'dashboard',
  },
];
