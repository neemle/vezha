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
 * VEZHA-25 A6 QA: the audit labels against what the backend really writes (`mcp/audit.rs`: the
 * status words are ok, denied, error, started, limited; the metadata holds numbers and booleans).
 * QA-A6-19, 20 and 21 were expected-fail cases while their findings were open; since the QA-fix
 * batch they are normal cases.
 */
describe('AuditListComponent MCP labels QA (VEZHA-25 A6)', () => {
  const row = (over: Omit<Partial<AuditLog>, 'metadata'> & { metadata: unknown }): AuditLog =>
    ({ id: 'a', actorType: 'McpToken', actorId: 'u', action: 'McpCall', resourceType: 'Server', resourceId: null, ip: null, createdAt: '2030-01-01T00:00:00Z', ...over }) as AuditLog;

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

  it('QA-A6-18 (pin): the backend statuses ok, denied, error, started are translated in uk', async () => {
    const c = await component('uk');
    for (const status of ['ok', 'denied', 'error', 'started']) {
      const text = c.mcpDetail(row({ metadata: { tool: 'read_file', path: '/a', status } }));
      expect(text, status).not.toContain(`(${status})`);
    }
  });

  // QA-A6-19: the backend also writes status `limited` (Outcome::Limited, a rate-limited call); the
  // SPA has no `audit.mcp.status.limited` key, so the row shows the English word whatever the language.
  it('QA-A6-19: the status "limited" is translated in uk', async () => {
    const c = await component('uk');
    const text = c.mcpDetail(row({ metadata: { tool: 'read_file', path: '/a', status: 'limited' } }));
    expect(text).not.toContain('(limited)');
  });

  // QA-A6-20: a nested value in a field the label reads renders "[object Object]" (String(value)). The
  // backend writes scalars there today; the SPA type is Record<string, string> and trusts it.
  it('QA-A6-20: an object or array in a metadata field never renders as [object Object]', async () => {
    const c = await component();
    const text = c.mcpDetail(row({ metadata: { tool: { a: 1 }, path: ['x'], bytes: { n: 1 } } }));
    expect(text).not.toContain('[object Object]');
  });

  // QA-A6-21: the mode change row prints the stored words (`off to read`) raw in every language.
  it('QA-A6-21: the mode words of a mode-change row are translated in uk', async () => {
    const c = await component('uk');
    const text = c.mcpDetail(row({ action: 'McpServerModeSet', actorType: 'User', metadata: { serverName: 'web-01', from: 'off', to: 'read' } }));
    expect(text).not.toMatch(/\boff\b|\bread\b/);
  });

  it('QA-A6-22 (pin): numbers and booleans in the metadata read as text, a McpToken row never shows the human', async () => {
    const c = await component();
    const r = row({ actorId: '33333333-3333-4333-8333-333333333333', metadata: { tokenName: 'ci-bot', tool: 'read_file', path: '/a', status: 'ok', bytes: 1200, durationMs: 12, coalesced: true } });
    expect(c.actorLabel(r)).toBe('MCP token: ci-bot');
    expect(c.mcpDetail(r)).toContain('1200 bytes');
    expect(c.actorLabel(row({ actorId: '33333333-3333-4333-8333-333333333333', metadata: null }))).not.toContain('3333');
  });
});
