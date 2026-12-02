import { routes } from './app.routes';

describe('App Routes', () => {
  it('should have routes defined', () => {
    expect(routes).toBeTruthy();
    expect(routes.length).toBeGreaterThan(0);
  });

  it('should redirect root to dashboard', () => {
    const rootRoute = routes.find((r) => r.path === '');
    expect(rootRoute).toBeTruthy();
    expect(rootRoute?.redirectTo).toBe('dashboard');
    expect(rootRoute?.pathMatch).toBe('full');
  });

  it('should have auth routes without guards', () => {
    const loginRoute = routes.find((r) => r.path === 'auth/login');
    const registerRoute = routes.find((r) => r.path === 'auth/register');
    const callbackRoute = routes.find((r) => r.path === 'auth/callback');
    expect(loginRoute).toBeTruthy();
    expect(registerRoute).toBeTruthy();
    expect(callbackRoute).toBeTruthy();
    expect(loginRoute?.canActivate).toBeUndefined();
    expect(registerRoute?.canActivate).toBeUndefined();
    expect(callbackRoute?.canActivate).toBeUndefined();
  });

  it('should have dashboard route with auth guard', () => {
    const route = routes.find((r) => r.path === 'dashboard');
    expect(route).toBeTruthy();
    expect(route?.canActivate).toBeTruthy();
    expect(route?.canActivate?.length).toBe(1);
  });

  it('should have protected cluster routes', () => {
    const listRoute = routes.find((r) => r.path === 'clusters');
    const detailRoute = routes.find((r) => r.path === 'clusters/:id');
    expect(listRoute?.canActivate).toBeTruthy();
    expect(detailRoute?.canActivate).toBeTruthy();
  });

  it('should have protected server routes', () => {
    const listRoute = routes.find((r) => r.path === 'clusters/:id/servers');
    const detailRoute = routes.find((r) => r.path === 'clusters/:clusterId/servers/:id');
    expect(listRoute?.canActivate).toBeTruthy();
    expect(detailRoute?.canActivate).toBeTruthy();
  });

  it('should have protected live-view route', () => {
    const route = routes.find((r) => r.path === 'clusters/:clusterId/servers/:serverId/live-view');
    expect(route).toBeTruthy();
    expect(route?.canActivate).toBeTruthy();
  });

  it('should have protected alert-rules route', () => {
    const route = routes.find((r) => r.path === 'alert-rules');
    expect(route).toBeTruthy();
    expect(route?.canActivate).toBeTruthy();
  });

  it('should have protected incident routes', () => {
    const listRoute = routes.find((r) => r.path === 'clusters/:id/incidents');
    const detailRoute = routes.find((r) => r.path === 'clusters/:clusterId/incidents/:id');
    expect(listRoute?.canActivate).toBeTruthy();
    expect(detailRoute?.canActivate).toBeTruthy();
  });

  it('should have protected notifications route', () => {
    const route = routes.find((r) => r.path === 'notifications');
    expect(route).toBeTruthy();
    expect(route?.canActivate).toBeTruthy();
  });

  it('should have protected audit route', () => {
    const route = routes.find((r) => r.path === 'clusters/:id/audit');
    expect(route).toBeTruthy();
    expect(route?.canActivate).toBeTruthy();
  });

  it('should have admin routes with double guards', () => {
    const adminRoute = routes.find((r) => r.path === 'admin/clusters');
    const geoBlocksRoute = routes.find((r) => r.path === 'admin/geo-blocks');
    expect(adminRoute?.canActivate?.length).toBe(2);
    expect(geoBlocksRoute?.canActivate?.length).toBe(2);
  });

  it('should have protected prometheus route', () => {
    const route = routes.find((r) => r.path === 'prometheus');
    expect(route).toBeTruthy();
    expect(route?.canActivate).toBeTruthy();
  });

  it('should have wildcard redirect to dashboard', () => {
    const wildcardRoute = routes.find((r) => r.path === '**');
    expect(wildcardRoute).toBeTruthy();
    expect(wildcardRoute?.redirectTo).toBe('dashboard');
  });

  it('should use lazy loading for all feature components', () => {
    const lazyRoutes = routes.filter(
      (r) => r.loadComponent !== undefined,
    );
    // Bump this when adding or removing a lazy-loaded feature route.
    // Current count reflects every feature page wired into app.routes.ts.
    // 35: the 33 before VEZHA-208 S13a plus the two routes of the metric explorer.
    // 36: the 35 above plus the cluster notification channels route (VEZHA-208 S7c).
    expect(lazyRoutes.length).toBe(36);
  });
});
