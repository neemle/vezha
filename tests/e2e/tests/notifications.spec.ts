import { test, expect } from '../fixtures/test-data.fixture';
import { NotificationsPage } from '../pages/notifications.page';

test.describe('Notifications', () => {
  test('should display notification channels page', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/notifications/channels', (route) => {
      if (route.request().method() === 'GET') {
        return route.fulfill({ status: 200, contentType: 'application/json', body: '[]' });
      }
      return route.continue();
    });

    const notifications = new NotificationsPage(page);
    await notifications.goto();
    await notifications.expectVisible();
  });

  test('should show empty state when no channels', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/notifications/channels', (route) => {
      if (route.request().method() === 'GET') {
        return route.fulfill({ status: 200, contentType: 'application/json', body: '[]' });
      }
      return route.continue();
    });

    const notifications = new NotificationsPage(page);
    await notifications.goto();

    await expect(page.getByText('No notification channels')).toBeVisible();
  });

  test('should create an email channel', async ({ authenticatedPage }) => {
    const page = authenticatedPage;
    let channelCreated = false;

    await page.route('**/api/notifications/channels', (route) => {
      if (route.request().method() === 'POST') {
        channelCreated = true;
        return route.fulfill({
          status: 201,
          contentType: 'application/json',
          body: JSON.stringify({
            id: 'ch-email',
            userId: 'user-1',
            type: 'Email',
            configJson: '{"email":"alerts@company.com"}',
            verified: false,
          }),
        });
      }
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(
          channelCreated
            ? [
                {
                  id: 'ch-email',
                  userId: 'user-1',
                  type: 'Email',
                  configJson: '{"email":"alerts@company.com"}',
                  verified: false,
                },
              ]
            : [],
        ),
      });
    });

    const notifications = new NotificationsPage(page);
    await notifications.goto();
    await notifications.openCreateForm();
    await notifications.fillCreateForm('Email', '{"email":"alerts@company.com"}');
    await notifications.submitCreateForm();

    await notifications.expectSnackbar('Channel created');
    await notifications.expectChannelCard('Email');
  });

  test('should create a telegram channel', async ({ authenticatedPage }) => {
    const page = authenticatedPage;
    let channelCreated = false;

    await page.route('**/api/notifications/channels', (route) => {
      if (route.request().method() === 'POST') {
        channelCreated = true;
        return route.fulfill({
          status: 201,
          contentType: 'application/json',
          body: JSON.stringify({
            id: 'ch-tg',
            userId: 'user-1',
            type: 'Telegram',
            configJson: '{"chatId":"12345"}',
            verified: false,
          }),
        });
      }
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(
          channelCreated
            ? [
                {
                  id: 'ch-tg',
                  userId: 'user-1',
                  type: 'Telegram',
                  configJson: '{"chatId":"12345"}',
                  verified: false,
                },
              ]
            : [],
        ),
      });
    });

    const notifications = new NotificationsPage(page);
    await notifications.goto();
    await notifications.openCreateForm();
    await notifications.fillCreateForm('Telegram', '{"chatId":"12345"}');
    await notifications.submitCreateForm();

    await notifications.expectSnackbar('Channel created');
    await notifications.expectChannelCard('Telegram');
  });

  test('should delete a channel with confirmation', async ({ authenticatedPage }) => {
    const page = authenticatedPage;
    let deleted = false;

    await page.route('**/api/notifications/channels', (route) => {
      if (route.request().method() === 'GET') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(
            deleted
              ? []
              : [
                  {
                    id: 'ch-del',
                    userId: 'user-1',
                    type: 'Email',
                    configJson: '{"email":"delete@test.com"}',
                    verified: true,
                  },
                ],
          ),
        });
      }
      return route.continue();
    });

    await page.route('**/api/notifications/channels/ch-del', (route) => {
      if (route.request().method() === 'DELETE') {
        deleted = true;
        return route.fulfill({ status: 204 });
      }
      return route.continue();
    });

    const notifications = new NotificationsPage(page);
    await notifications.goto();
    await notifications.expectChannelCard('Email');
    await notifications.deleteChannel('Email');

    await expect(page.getByText('Are you sure you want to delete')).toBeVisible();
    await notifications.confirmDelete();

    await notifications.expectSnackbar('Channel deleted');
  });

  test('should generate telegram link and display token', async ({ authenticatedPage }) => {
    const page = authenticatedPage;

    await page.route('**/api/notifications/channels', (route) => {
      if (route.request().method() === 'GET') {
        return route.fulfill({ status: 200, contentType: 'application/json', body: '[]' });
      }
      return route.continue();
    });

    await page.route('**/api/notifications/telegram/link', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          token: 'abc123def456',
          expiresAt: new Date(Date.now() + 600000).toISOString(),
        }),
      }),
    );

    const notifications = new NotificationsPage(page);
    await notifications.goto();
    await notifications.clickLinkTelegram();
    await notifications.expectTelegramCard();

    await expect(page.locator('.telegram-command')).toContainText('/link abc123def456');
  });
});
