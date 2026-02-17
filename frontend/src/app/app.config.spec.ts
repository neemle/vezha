import { appConfig } from './app.config';

describe('App Config', () => {
  it('should have providers defined', () => {
    expect(appConfig).toBeTruthy();
    expect(appConfig.providers).toBeTruthy();
    expect(appConfig.providers.length).toBeGreaterThan(0);
  });

  it('should have at least 4 providers configured', () => {
    expect(appConfig.providers.length).toBeGreaterThanOrEqual(4);
  });
});
