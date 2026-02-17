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
  },
  {
    path: 'auth/register',
    loadComponent: () =>
      import('./features/auth/register.component').then(
        (m) => m.RegisterComponent,
      ),
  },
  {
    path: 'dashboard',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/dashboard/dashboard.component').then(
        (m) => m.DashboardComponent,
      ),
  },
  {
    path: 'clusters',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/clusters/cluster-list.component').then(
        (m) => m.ClusterListComponent,
      ),
  },
  {
    path: 'clusters/:id',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/clusters/cluster-detail.component').then(
        (m) => m.ClusterDetailComponent,
      ),
  },
  {
    path: 'servers/cluster/:id',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/servers/server-list.component').then(
        (m) => m.ServerListComponent,
      ),
  },
  {
    path: 'servers/:id',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/servers/server-detail.component').then(
        (m) => m.ServerDetailComponent,
      ),
  },
  {
    path: 'live-view/:serverId',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/live-view/live-view.component').then(
        (m) => m.LiveViewComponent,
      ),
  },
  {
    path: 'terminal/:serverId',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/terminal/terminal.component').then(
        (m) => m.TerminalComponent,
      ),
  },
  {
    path: 'vnc/:serverId',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/vnc/vnc.component').then((m) => m.VncComponent),
  },
  {
    path: 'alert-rules',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/alert-rules/alert-rule-list.component').then(
        (m) => m.AlertRuleListComponent,
      ),
  },
  {
    path: 'incidents/cluster/:id',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/incidents/incident-list.component').then(
        (m) => m.IncidentListComponent,
      ),
  },
  {
    path: 'incidents/:id',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/incidents/incident-detail.component').then(
        (m) => m.IncidentDetailComponent,
      ),
  },
  {
    path: 'notifications',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/notifications/channel-list.component').then(
        (m) => m.ChannelListComponent,
      ),
  },
  {
    path: 'audit/cluster/:id',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/audit/audit-list.component').then(
        (m) => m.AuditListComponent,
      ),
  },
  {
    path: 'admin',
    canActivate: [authGuard, adminGuard],
    loadComponent: () =>
      import('./features/admin/license-management.component').then(
        (m) => m.LicenseManagementComponent,
      ),
  },
  {
    path: 'admin/geo-blocks',
    canActivate: [authGuard, adminGuard],
    loadComponent: () =>
      import('./features/admin/geo-blocks.component').then(
        (m) => m.GeoBlocksComponent,
      ),
  },
  {
    path: 'prometheus',
    canActivate: [authGuard],
    loadComponent: () =>
      import('./features/prometheus/prometheus-config.component').then(
        (m) => m.PrometheusConfigComponent,
      ),
  },
  {
    path: '**',
    redirectTo: 'dashboard',
  },
];
