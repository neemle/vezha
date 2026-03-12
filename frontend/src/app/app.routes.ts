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
      parent: { label: 'Clusters', path: '/clusters' },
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
      parent: { label: 'Clusters', path: '/clusters' },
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
      parent: { label: 'Clusters', path: '/clusters' },
    },
  },
  {
    path: 'live-view/:serverId',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/live-view/live-view.component').then(
        (m) => m.LiveViewComponent,
      ),
    data: {
      breadcrumb: 'Live View',
      parent: { label: 'Clusters', path: '/clusters' },
    },
  },
  {
    path: 'historical/:serverId',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/historical-view/historical-view.component').then(
        (m) => m.HistoricalViewComponent,
      ),
    data: {
      breadcrumb: 'Historical View',
      parent: { label: 'Clusters', path: '/clusters' },
    },
  },
  {
    path: 'terminal/:serverId',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/terminal/terminal.component').then(
        (m) => m.TerminalComponent,
      ),
    data: {
      breadcrumb: 'Terminal',
      parent: { label: 'Clusters', path: '/clusters' },
    },
  },
  {
    path: 'vnc/:serverId',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/vnc/vnc.component').then((m) => m.VncComponent),
    data: {
      breadcrumb: 'Remote Desktop',
      parent: { label: 'Clusters', path: '/clusters' },
    },
  },
  {
    path: 'processes/:serverId',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/processes/process-list.component').then(
        (m) => m.ProcessListComponent,
      ),
    data: {
      breadcrumb: 'Processes',
      parent: { label: 'Clusters', path: '/clusters' },
    },
  },
  {
    path: 'services/:serverId',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/services/service-list.component').then(
        (m) => m.ServiceListComponent,
      ),
    data: {
      breadcrumb: 'Services',
      parent: { label: 'Clusters', path: '/clusters' },
    },
  },
  {
    path: 'containers/:serverId',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/containers/container-list.component').then(
        (m) => m.ContainerListComponent,
      ),
    data: {
      breadcrumb: 'Containers',
      parent: { label: 'Clusters', path: '/clusters' },
    },
  },
  {
    path: 'docker-exec/:serverId/:containerId',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/containers/container-exec.component').then(
        (m) => m.ContainerExecComponent,
      ),
    data: {
      breadcrumb: 'Docker Exec',
      parent: { label: 'Clusters', path: '/clusters' },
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
    path: 'incidents/cluster/:id',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/incidents/incident-list.component').then(
        (m) => m.IncidentListComponent,
      ),
    data: {
      breadcrumb: 'Incidents',
      parent: { label: 'Clusters', path: '/clusters' },
    },
  },
  {
    path: 'incidents/:id',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/incidents/incident-detail.component').then(
        (m) => m.IncidentDetailComponent,
      ),
    data: {
      breadcrumb: 'Incident Details',
      parent: { label: 'Clusters', path: '/clusters' },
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
    path: 'audit/cluster/:id',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/audit/audit-list.component').then(
        (m) => m.AuditListComponent,
      ),
    data: {
      breadcrumb: 'Audit Log',
      parent: { label: 'Clusters', path: '/clusters' },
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
      parent: { label: 'Admin Servers', path: '/admin/servers' },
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
    path: '**',
    redirectTo: 'dashboard',
  },
];
