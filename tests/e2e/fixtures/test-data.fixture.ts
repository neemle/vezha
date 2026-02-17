import { type APIRequestContext } from '@playwright/test';
import { test as authTest, type TestUser } from './auth.fixture';

const API_BASE = process.env.API_BASE_URL ?? 'http://localhost:5000';

// ---------------------------------------------------------------------------
// Helper functions to seed test data via API
// ---------------------------------------------------------------------------

export interface TestCluster {
  id: string;
  ownerId: string;
  name: string;
}

export interface TestAlertRule {
  id: string;
  clusterId: string;
  metricKey: string;
}

export interface TestNotificationChannel {
  id: string;
  type: string;
}

function authHeaders(user: TestUser) {
  return { Authorization: `Bearer ${user.accessToken}` };
}

export async function createCluster(
  request: APIRequestContext,
  user: TestUser,
  name: string,
): Promise<TestCluster> {
  const resp = await request.post(`${API_BASE}/api/clusters`, {
    headers: authHeaders(user),
    data: { name },
  });
  if (!resp.ok()) {
    throw new Error(`Failed to create cluster: ${resp.status()} ${await resp.text()}`);
  }
  const body = await resp.json();
  return { id: body.id, ownerId: body.ownerId, name: body.name };
}

export async function deleteCluster(
  request: APIRequestContext,
  user: TestUser,
  clusterId: string,
): Promise<void> {
  await request.delete(`${API_BASE}/api/clusters/${clusterId}`, {
    headers: authHeaders(user),
  });
}

export async function createAlertRule(
  request: APIRequestContext,
  user: TestUser,
  clusterId: string,
  metricKey: string = 'cpu.total_pct',
): Promise<TestAlertRule> {
  const resp = await request.post(`${API_BASE}/api/alert-rules`, {
    headers: authHeaders(user),
    data: {
      clusterId,
      metricKey,
      comparator: 'Above',
      warnEnabled: true,
      warnThreshold: 80,
      critEnabled: true,
      critThreshold: 95,
      cooldownSeconds: 300,
    },
  });
  if (!resp.ok()) {
    throw new Error(`Failed to create alert rule: ${resp.status()} ${await resp.text()}`);
  }
  const body = await resp.json();
  return { id: body.id, clusterId: body.clusterId, metricKey: body.metricKey };
}

export async function deleteAlertRule(
  request: APIRequestContext,
  user: TestUser,
  ruleId: string,
): Promise<void> {
  await request.delete(`${API_BASE}/api/alert-rules/${ruleId}`, {
    headers: authHeaders(user),
  });
}

export async function createNotificationChannel(
  request: APIRequestContext,
  user: TestUser,
  type: string = 'Email',
  configJson?: string,
): Promise<TestNotificationChannel> {
  const resp = await request.post(`${API_BASE}/api/notifications/channels`, {
    headers: authHeaders(user),
    data: {
      type,
      configJson: configJson ?? '{"email":"e2e@test.vezha.io"}',
    },
  });
  if (!resp.ok()) {
    throw new Error(`Failed to create channel: ${resp.status()} ${await resp.text()}`);
  }
  const body = await resp.json();
  return { id: body.id, type: body.type };
}

export async function deleteNotificationChannel(
  request: APIRequestContext,
  user: TestUser,
  channelId: string,
): Promise<void> {
  await request.delete(`${API_BASE}/api/notifications/channels/${channelId}`, {
    headers: authHeaders(user),
  });
}

// ---------------------------------------------------------------------------
// Extended test fixture that includes data helpers
// ---------------------------------------------------------------------------

export interface TestDataFixtures {
  seedCluster: (name?: string) => Promise<TestCluster>;
  seedAlertRule: (clusterId: string, metricKey?: string) => Promise<TestAlertRule>;
  seedNotificationChannel: (type?: string, config?: string) => Promise<TestNotificationChannel>;
  cleanup: () => Promise<void>;
}

export const test = authTest.extend<TestDataFixtures>({
  seedCluster: async ({ apiContext, testUser }, use) => {
    const created: string[] = [];

    const factory = async (name?: string) => {
      const uniqueId = Date.now().toString(36);
      const cluster = await createCluster(
        apiContext,
        testUser,
        name ?? `E2E-Cluster-${uniqueId}`,
      );
      created.push(cluster.id);
      return cluster;
    };

    await use(factory);

    for (const id of created) {
      try {
        await deleteCluster(apiContext, testUser, id);
      } catch {
        // best-effort cleanup
      }
    }
  },

  seedAlertRule: async ({ apiContext, testUser }, use) => {
    const created: string[] = [];

    const factory = async (clusterId: string, metricKey?: string) => {
      const rule = await createAlertRule(apiContext, testUser, clusterId, metricKey);
      created.push(rule.id);
      return rule;
    };

    await use(factory);

    for (const id of created) {
      try {
        await deleteAlertRule(apiContext, testUser, id);
      } catch {
        // best-effort cleanup
      }
    }
  },

  seedNotificationChannel: async ({ apiContext, testUser }, use) => {
    const created: string[] = [];

    const factory = async (type?: string, config?: string) => {
      const channel = await createNotificationChannel(apiContext, testUser, type, config);
      created.push(channel.id);
      return channel;
    };

    await use(factory);

    for (const id of created) {
      try {
        await deleteNotificationChannel(apiContext, testUser, id);
      } catch {
        // best-effort cleanup
      }
    }
  },

  cleanup: async ({}, use) => {
    const noop = async () => {
      // Real cleanup is handled by each seed fixture's teardown above
    };
    await use(noop);
  },
});

export { expect } from '@playwright/test';
