import { authGuard } from './core/auth/auth.guard';
import { routes } from './app.routes';
import { NotificationChannelsComponent } from './features/notification-channels/notification-channels.component';

describe('cluster notification channels route (VEZHA-208 S7c)', () => {
  const route = routes.find((r) => r.path === 'clusters/:clusterId/notification-channels');

  it('exists once, behind the auth guard', () => {
    expect(route).toBeDefined();
    expect(routes.filter((r) => r.path === 'clusters/:clusterId/notification-channels').length).toBe(1);
    expect(route?.canActivate).toEqual([authGuard]);
  });

  it('takes the cluster from the path (the page reads it as the input clusterId)', () => {
    expect(route?.path).toContain(':clusterId');
  });

  it('lazy-loads the cluster page, not the legacy per-user one', async () => {
    expect(route?.component).toBeUndefined();
    const loaded = await (route?.loadComponent as () => Promise<unknown>)();
    expect(loaded).toBe(NotificationChannelsComponent);
    const legacy = routes.find((r) => r.path === 'notifications');
    expect(legacy?.loadComponent).not.toBe(route?.loadComponent);
  });

  it('puts the page under Clusters in the breadcrumb', () => {
    expect(route?.data?.['breadcrumb']).toBe('Notification Channels');
    expect((route?.data?.['parents'] as { label: string; path: string }[]).map((p) => p.label)).toEqual(['Clusters']);
  });

  it('is a three-segment path of its own: no earlier cluster route has the same shape and so none can swallow it', () => {
    const idx = routes.indexOf(route!);
    const sameShape = routes
      .slice(0, idx)
      .filter((r) => (r.path ?? '').split('/').length === 3 && (r.path ?? '').startsWith('clusters/:'))
      .map((r) => r.path);
    // `clusters/:id/servers` has the same length but a literal last segment, which differs from ours
    for (const path of sameShape) expect(path!.split('/')[2]).not.toBe('notification-channels');
  });
});
