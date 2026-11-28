import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { AuditListComponent } from './audit-list.component';
import { AuditService } from '../../core/api/audit.service';
import { AuditLog } from '../../core/models/audit-log.model';
import en from '../../../../public/assets/i18n/en.json';
import uk from '../../../../public/assets/i18n/uk.json';

/**
 * VEZHA-25 A6 QA-fix batch, QA-A6-F09: the audit detail words are translated (status `limited`, the
 * mode words), a count is pluralised for the language, and a nested value is never `[object Object]`.
 */
describe('AuditListComponent MCP details QA-fix batch (VEZHA-25 A6)', () => {
  const row = (over: Omit<Partial<AuditLog>, 'metadata'> & { metadata: unknown }): AuditLog =>
    ({ id: 'a', actorType: 'User', actorId: 'u', action: 'McpCall', resourceType: 'Server', resourceId: null, ip: null, createdAt: '2030-01-01T00:00:00Z', ...over }) as AuditLog;

  async function component(lang: 'en' | 'uk' = 'en'): Promise<AuditListComponent> {
    await TestBed.configureTestingModule({
      imports: [AuditListComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: AuditService, useValue: { getByCluster: vi.fn() } },
      ],
    }).compileComponents();
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', en);
    translate.setTranslation('uk', uk);
    translate.use(lang);
    return TestBed.createComponent(AuditListComponent).componentInstance;
  }

  it('the status "limited" reads in words in en and in uk, never the bare English word in uk', async () => {
    const meta = { tool: 'read_file', path: '/a', status: 'limited' };
    expect((await component('en')).mcpDetail(row({ metadata: meta }))).toBe('read_file /a (rate limited)');
    TestBed.resetTestingModule();
    expect((await component('uk')).mcpDetail(row({ metadata: meta }))).toBe(`read_file /a (${uk.audit.mcp.status.limited})`);
  });

  it('a status the SPA does not know shows the stored word', async () => {
    const c = await component('uk');
    expect(c.mcpDetail(row({ metadata: { tool: 'read_file', status: 'martian' } }))).toBe('read_file (martian)');
  });

  it('the mode-change row translates both words: en "off to read", uk in Ukrainian', async () => {
    const meta = { serverName: 'web-01', from: 'off', to: 'read' };
    const r = row({ action: 'McpServerModeSet', metadata: meta });
    expect((await component('en')).mcpDetail(r)).toBe('web-01: off to read');
    TestBed.resetTestingModule();
    expect((await component('uk')).mcpDetail(r)).toBe('web-01: вимкнено на читання');
  });

  it('a mode word the SPA does not know is shown as stored', async () => {
    const c = await component();
    expect(c.mcpDetail(row({ action: 'McpServerModeSet', metadata: { serverName: 's', from: 'off', to: 'turbo' } }))).toBe('s: off to turbo');
  });

  it('counts are pluralised: 1 token / 2 tokens, 0 roots, 1 root with and without widening', async () => {
    const c = await component('en');
    const revoke = (n: number) => c.mcpDetail(row({ action: 'McpRevokeAll', metadata: { revoked: n } }));
    expect(revoke(1)).toBe('1 token revoked');
    expect(revoke(2)).toBe('2 tokens revoked');
    expect(revoke(0)).toBe('0 tokens revoked');
    const roots = (n: number, widened: boolean) =>
      c.mcpDetail(row({ action: 'McpRootsSet', metadata: { serverName: 'web-01', count: n, widened } }));
    expect(roots(1, false)).toBe('web-01: 1 root');
    expect(roots(3, false)).toBe('web-01: 3 roots');
    expect(roots(1, true)).toBe('web-01: 1 root, access widened');
    expect(roots(0, true)).toBe('web-01: 0 roots, access widened');
    // absent or malformed counts read 0, never NaN
    expect(c.mcpDetail(row({ action: 'McpRevokeAll', metadata: {} }))).toBe('0 tokens revoked');
    expect(c.mcpDetail(row({ action: 'McpRevokeAll', metadata: { revoked: 'many' } }))).toBe('0 tokens revoked');
  });

  it('a server name with a pipe does not split the plural text', async () => {
    const c = await component('en');
    expect(c.mcpDetail(row({ action: 'McpRootsSet', metadata: { serverName: 'a|b', count: 2, widened: false } }))).toBe('a|b: 2 roots');
  });

  it('the Ukrainian counts read in the Ukrainian wording', async () => {
    const c = await component('uk');
    expect(c.mcpDetail(row({ action: 'McpRevokeAll', metadata: { revoked: 3 } }))).toBe('Відкликано токенів: 3');
    expect(c.mcpDetail(row({ action: 'McpRootsSet', metadata: { serverName: 'web-01', count: 2, widened: true } }))).toBe('web-01: коренів: 2, доступ розширено');
  });

  it('an object or array in any field never renders as [object Object] or as a JSON dump', async () => {
    const c = await component('en');
    const text = c.mcpDetail(row({ metadata: { tool: { a: 1 }, path: ['x'], status: { s: 1 }, reason: [1], bytes: { n: 1 } } }));
    expect(text).toBe(en.audit.mcp.noTool);
    for (const action of ['McpTokenCreate', 'McpServerModeSet', 'McpRootsSet', 'McpRevokeAll']) {
      const t = c.mcpDetail(row({ action, metadata: { tokenName: { a: 1 }, serverName: ['x'], from: {}, to: [], count: {}, revoked: [] } }));
      expect(t, action).not.toContain('[object');
      expect(t, action).not.toContain('{');
    }
  });
});
