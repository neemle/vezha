import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { HttpErrorResponse } from '@angular/common/http';
import { Subject, of, throwError } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { TranslateModule, TranslateService } from '@ngx-translate/core';
import { MCP_PROBE_TIMEOUT_MS, McpServerCardComponent } from './mcp-server-card.component';
import { McpApiService } from '../../core/api/mcp-api.service';
import { McpProbeResult, McpServerSettings } from '../../core/models/mcp.model';
import { MCP_FULL_OFFERED_TOKEN, MyRole } from '../../core/utils/server-roles';
import en from '../../../../public/assets/i18n/en.json';
import uk from '../../../../public/assets/i18n/uk.json';

/**
 * VEZHA-25 A6: the per-server MCP card. HTTP is mocked at `McpApiService` (the shapes are those of
 * `swagger.json`); the translations are the real en.json / uk.json.
 */
describe('McpServerCardComponent (VEZHA-25 A6)', () => {
  const CID = 'cluster-1';
  const SID = 'server-1';

  let api: Record<string, ReturnType<typeof vi.fn>>;
  let message: { success: ReturnType<typeof vi.fn>; error: ReturnType<typeof vi.fn> };
  let fixture: ComponentFixture<McpServerCardComponent>;

  const settings = (over: Partial<McpServerSettings> = {}): McpServerSettings => ({
    serverId: SID,
    serverName: 'web-01',
    mode: 'off',
    effectiveMode: 'off',
    fullUntil: null,
    fullActive: false,
    roots: [],
    updatedAt: null,
    updatedBy: null,
    agentCapable: true,
    identityVerified: true,
    platformPaused: false,
    ...over,
  });

  const probeResult = (over: Partial<McpProbeResult> = {}): McpProbeResult => ({
    serverId: SID,
    reachable: true,
    state: 'ok',
    reason: null,
    rootCount: 2,
    maxReadBytes: 262144,
    maxListEntries: 1000,
    platformSupported: true,
    capabilities: ['mcp_fs_v1'],
    ...over,
  });

  const OWNER: MyRole = { role: 'Owner', isPlatformAdmin: false };
  const ADMIN: MyRole = { role: 'Admin', isPlatformAdmin: false };
  const PLATFORM_ADMIN: MyRole = { role: null, isPlatformAdmin: true };
  const PLATFORM_ADMIN_VIEWER: MyRole = { role: 'Viewer', isPlatformAdmin: true };
  const MANAGER: MyRole = { role: 'Manager', isPlatformAdmin: false };
  const VIEWER: MyRole = { role: 'Viewer', isPlatformAdmin: false };

  async function create(
    me: MyRole | null,
    opts: { grantHolder?: boolean; fullOffered?: boolean; lang?: 'en' | 'uk' } = {},
  ): Promise<McpServerCardComponent> {
    await TestBed.configureTestingModule({
      imports: [McpServerCardComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        { provide: McpApiService, useValue: api },
        { provide: NzMessageService, useValue: message },
        { provide: MCP_FULL_OFFERED_TOKEN, useValue: opts.fullOffered ?? false },
      ],
    }).compileComponents();
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', en);
    translate.setTranslation('uk', uk);
    translate.use(opts.lang ?? 'en');

    fixture = TestBed.createComponent(McpServerCardComponent);
    fixture.componentRef.setInput('clusterId', CID);
    fixture.componentRef.setInput('serverId', SID);
    fixture.componentRef.setInput('me', me);
    fixture.componentRef.setInput('grantHolder', opts.grantHolder ?? false);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
    return fixture.componentInstance;
  }

  const el = () => fixture.nativeElement as HTMLElement;
  const q = (testId: string) => el().querySelector<HTMLElement>(`[data-testid="${testId}"]`);
  const radio = (mode: string) =>
    el().querySelector<HTMLInputElement>(`input[type="radio"][value="${mode}"]`);
  const roots = () => el().querySelector<HTMLTextAreaElement>('textarea');
  const saveButton = () => q('mcp-save') as HTMLButtonElement | null;
  async function settle(): Promise<void> {
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
  }
  async function type(textarea: HTMLTextAreaElement, text: string): Promise<void> {
    textarea.value = text;
    textarea.dispatchEvent(new Event('input'));
    await settle();
  }
  async function pick(mode: string): Promise<void> {
    const r = radio(mode)!;
    r.checked = true;
    r.dispatchEvent(new Event('change'));
    await settle();
  }

  beforeEach(() => {
    api = {
      getServerSettings: vi.fn().mockReturnValue(of(settings())),
      putServerSettings: vi.fn(),
      probe: vi.fn(),
    };
    message = { success: vi.fn(), error: vi.fn() };
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  describe('who sees the card (the roles the backend passes)', () => {
    for (const [label, me, grantHolder] of [
      ['Owner', OWNER, false],
      ['Admin', ADMIN, false],
      ['platform admin who is not a member', PLATFORM_ADMIN, false],
      ['platform admin who is a Viewer member', PLATFORM_ADMIN_VIEWER, false],
      ['legacy grant holder', null, true],
    ] as const) {
      it(`shows the card and loads the settings for the ${label}`, async () => {
        await create(me, { grantHolder });
        expect(q('mcp-server-card')).not.toBeNull();
        expect(api['getServerSettings']).toHaveBeenCalledWith(CID, SID);
      });
    }

    for (const [label, me] of [
      ['Manager', MANAGER],
      ['Viewer', VIEWER],
      ['caller whose role is not known yet', null],
      ['caller with an unknown role', { role: 'Auditor', isPlatformAdmin: false }],
      ['caller with a lower-case role', { role: 'admin', isPlatformAdmin: false }],
    ] as const) {
      it(`shows no card and asks the backend nothing for the ${label}`, async () => {
        await create(me);
        expect(q('mcp-server-card')).toBeNull();
        expect(el().textContent).not.toContain('MCP');
        expect(api['getServerSettings']).not.toHaveBeenCalled();
      });
    }

    it('shows the card (and loads) once a late my-role answer makes the caller an Admin', async () => {
      await create(null);
      expect(q('mcp-server-card')).toBeNull();
      fixture.componentRef.setInput('me', ADMIN);
      await settle();
      expect(q('mcp-server-card')).not.toBeNull();
      expect(api['getServerSettings']).toHaveBeenCalledTimes(1);
    });
  });

  describe('which controls each role gets', () => {
    it('Owner and Admin: kill switch, read, editable roots; full is offered as unavailable', async () => {
      for (const me of [OWNER, ADMIN]) {
        TestBed.resetTestingModule();
        await create(me);
        expect(radio('off')!.disabled).toBe(false);
        expect(radio('read')!.disabled).toBe(false);
        expect(roots()!.readOnly).toBe(false);
        expect(radio('full')!.disabled).toBe(true);
        expect(q('mcp-full-unavailable')).not.toBeNull();
        expect(q('mcp-no-grant')).toBeNull();
      }
    });

    for (const [label, me, grantHolder] of [
      ['platform admin who is not a member', PLATFORM_ADMIN, false],
      ['platform admin who is a Viewer member', PLATFORM_ADMIN_VIEWER, false],
      ['legacy grant holder', null, true],
    ] as const) {
      it(`${label}: may switch off and probe, may NOT enable read or edit the roots`, async () => {
        await create(me, { grantHolder });
        expect(radio('off')!.disabled).toBe(false);
        expect(radio('read')!.disabled).toBe(true);
        expect(radio('full')!.disabled).toBe(true);
        expect(roots()!.readOnly).toBe(true);
        expect(q('mcp-no-grant')).not.toBeNull();
        expect(q('mcp-probe')).not.toBeNull();
      });

      it(`${label}: switching a read server off sends mode off alone (roots untouched)`, async () => {
        api['getServerSettings'].mockReturnValue(
          of(settings({ mode: 'read', effectiveMode: 'read', roots: ['/srv'] })),
        );
        api['putServerSettings'].mockReturnValue(of(settings()));
        await create(me, { grantHolder });
        await pick('off');
        expect(saveButton()!.disabled).toBe(false);
        saveButton()!.click();
        expect(api['putServerSettings']).toHaveBeenCalledWith(CID, SID, { mode: 'off' });
      });
    }

    it('a caller who may not grant never gets a request that grants, even through the component API', async () => {
      api['getServerSettings'].mockReturnValue(of(settings()));
      const c = await create(PLATFORM_ADMIN);
      c.chooseMode('read');
      expect(c.canSave()).toBe(false);
      c.save();
      expect(api['putServerSettings']).not.toHaveBeenCalled();
      c.chooseMode('off');
      c.onRootsInput('/etc');
      expect(c.canSave()).toBe(false);
    });
  });

  describe('mode full (not reachable in wave A)', () => {
    it('is shown as unavailable, never selectable, for the Owner too', async () => {
      const c = await create(OWNER);
      expect(radio('full')!.disabled).toBe(true);
      expect(c.canFull()).toBe(false);
      c.chooseMode('full');
      expect(c.updateBody()).toBeNull();
      expect(q('mcp-full-form')).toBeNull();
    });

    it('once offered (wave C): the Owner can pick it; it asks the typed server name and the time box', async () => {
      api['putServerSettings'].mockReturnValue(
        of(settings({ mode: 'full', effectiveMode: 'full', fullActive: true })),
      );
      const c = await create(OWNER, { fullOffered: true });
      expect(radio('full')!.disabled).toBe(false);
      await pick('full');
      expect(q('mcp-full-form')).not.toBeNull();
      expect(saveButton()!.disabled).toBe(true); // no typed name yet
      c.confirmName.set('web-01');
      c.fullMinutes.set(30);
      await settle();
      expect(saveButton()!.disabled).toBe(false);
      saveButton()!.click();
      expect(api['putServerSettings']).toHaveBeenCalledWith(CID, SID, {
        mode: 'full',
        fullForMinutes: 30,
        confirmServerName: 'web-01',
      });
    });

    it('once offered: an Admin still cannot pick it, and a time box outside 1..480 is not sent', async () => {
      const admin = await create(ADMIN, { fullOffered: true });
      expect(radio('full')!.disabled).toBe(true);
      expect(admin.canFull()).toBe(false);

      TestBed.resetTestingModule();
      const owner = await create(OWNER, { fullOffered: true });
      owner.chooseMode('full');
      owner.confirmName.set('web-01');
      owner.fullMinutes.set(481);
      expect(owner.updateBody()).toBeNull();
      owner.fullMinutes.set(480);
      expect(owner.updateBody()?.fullForMinutes).toBe(480);
    });

    it('shows the time box of a full mode that is running, and says when it has ended', async () => {
      api['getServerSettings'].mockReturnValue(
        of(settings({ mode: 'full', effectiveMode: 'full', fullActive: true, fullUntil: '2030-01-01T10:00:00Z' })),
      );
      await create(ADMIN);
      expect(q('mcp-full-until')).not.toBeNull();
      expect(q('mcp-full-expired')).toBeNull();

      TestBed.resetTestingModule();
      api['getServerSettings'].mockReturnValue(
        of(settings({ mode: 'full', effectiveMode: 'read', fullActive: false, fullUntil: '2020-01-01T10:00:00Z' })),
      );
      await create(ADMIN);
      expect(q('mcp-full-expired')).not.toBeNull();
      expect(q('mcp-effective-mode')!.textContent).toContain('Read');
    });

    it('an Admin may lower a full mode to read', async () => {
      api['getServerSettings'].mockReturnValue(
        of(settings({ mode: 'full', effectiveMode: 'full', fullActive: true, fullUntil: '2030-01-01T10:00:00Z' })),
      );
      api['putServerSettings'].mockReturnValue(of(settings({ mode: 'read', effectiveMode: 'read' })));
      await create(ADMIN);
      await pick('read');
      saveButton()!.click();
      expect(api['putServerSettings']).toHaveBeenCalledWith(CID, SID, { mode: 'read' });
    });
  });

  describe('saving the mode and the roots', () => {
    it('enables read with normalised roots; the saved settings come back into the form', async () => {
      api['putServerSettings'].mockReturnValue(
        of(settings({ mode: 'read', effectiveMode: 'read', roots: ['/var/www', '/opt/app'] })),
      );
      await create(ADMIN);
      expect(saveButton()!.disabled).toBe(true); // nothing changed
      await pick('read');
      await type(roots()!, '/var/www/\n\n/opt//app\n/var/www');
      saveButton()!.click();
      expect(api['putServerSettings']).toHaveBeenCalledWith(CID, SID, {
        mode: 'read',
        roots: ['/var/www', '/opt/app'],
      });
      await settle();
      expect(message.success).toHaveBeenCalledWith(en.mcp.server.saved);
      expect(roots()!.value).toBe('/var/www\n/opt/app');
      expect(saveButton()!.disabled).toBe(true);
    });

    it('sends no roots when only the mode changed (absent leaves them as they are)', async () => {
      api['getServerSettings'].mockReturnValue(of(settings({ roots: ['/srv'] })));
      api['putServerSettings'].mockReturnValue(of(settings({ mode: 'read', roots: ['/srv'] })));
      await create(OWNER);
      await pick('read');
      saveButton()!.click();
      expect(api['putServerSettings']).toHaveBeenCalledWith(CID, SID, { mode: 'read' });
    });

    it('an edit of the roots of an off server is a roots edit: mode off WITH roots', async () => {
      api['putServerSettings'].mockReturnValue(of(settings({ roots: ['/srv'] })));
      await create(OWNER);
      await type(roots()!, '/srv');
      saveButton()!.click();
      expect(api['putServerSettings']).toHaveBeenCalledWith(CID, SID, { mode: 'off', roots: ['/srv'] });
    });

    it('an empty roots text clears the roots and says that means no file access', async () => {
      api['getServerSettings'].mockReturnValue(of(settings({ mode: 'read', roots: ['/srv'] })));
      api['putServerSettings'].mockReturnValue(of(settings({ mode: 'read', roots: [] })));
      await create(OWNER);
      await type(roots()!, '');
      expect(el().textContent).toContain(en.mcp.server.rootsEmpty);
      saveButton()!.click();
      expect(api['putServerSettings']).toHaveBeenCalledWith(CID, SID, { mode: 'read', roots: [] });
    });

    for (const [label, text, key] of [
      ['a relative path', 'var/www', 'rootNotAbsolute'],
      ['a path with ..', '/a/../b', 'rootDotDot'],
      ['a NUL', '/a\u0000b', 'rootBadChar'],
      ['a backslash', '/a\\b', 'rootBadChar'],
      ['a root over 4096 bytes', '/' + 'a'.repeat(4096), 'rootTooLong'],
    ] as const) {
      it(`refuses ${label} in the browser and sends nothing`, async () => {
        await create(OWNER);
        await pick('read');
        await type(roots()!, text);
        expect(q('mcp-roots-error')!.textContent).toContain(en.mcp.validation[key]);
        expect(saveButton()!.disabled).toBe(true);
        expect(api['putServerSettings']).not.toHaveBeenCalled();
      });
    }

    it('refuses more than 64 roots and names the line of a bad root', async () => {
      const c = await create(OWNER);
      await type(roots()!, Array.from({ length: 65 }, (_, i) => `/r${i}`).join('\n'));
      expect(q('mcp-roots-error')!.textContent).toContain(en.mcp.validation.tooManyRoots);
      await type(roots()!, '/ok\nbad');
      expect(c.rootsError()).toContain('2');
    });

    it('maps the 403 of a role the UI showed a button to (0x00100018) and shows our text, escaped', async () => {
      api['putServerSettings'].mockReturnValue(
        throwError(
          () =>
            new HttpErrorResponse({
              status: 403,
              error: { error: '<img src=x onerror=alert(1)>', code: '0x00100018' },
            }),
        ),
      );
      await create(ADMIN);
      await pick('read');
      saveButton()!.click();
      await settle();
      expect(message.error).toHaveBeenCalledWith(en.mcp.error.notExplicitMember);
      expect(q('mcp-save-error')!.textContent).toContain(en.mcp.error.notExplicitMember);
      expect(el().innerHTML).not.toContain('<img');
    });

    it('an unmapped backend text reaches neither the toast nor the page: our status-class text does (QA-A6-F05)', async () => {
      api['putServerSettings'].mockReturnValue(
        throwError(
          () => new HttpErrorResponse({ status: 500, error: { error: '<b onmouseover=x>boom</b>' } }),
        ),
      );
      await create(ADMIN);
      await pick('read');
      saveButton()!.click();
      await settle();
      const toast = message.error.mock.calls.at(-1)![0] as string;
      expect(toast).toBe(en.mcp.error.serverError);
      expect(toast).not.toContain('boom');
      expect(q('mcp-save-error')!.textContent).toContain(en.mcp.error.serverError);
      expect(el().textContent).not.toContain('boom');
      expect(el().innerHTML).not.toContain('<b onmouseover');
    });

    it('the status-class text is Ukrainian in uk (no English sentence of the backend)', async () => {
      api['putServerSettings'].mockReturnValue(
        throwError(() => new HttpErrorResponse({ status: 403, error: { error: 'Forbidden by policy X' } })),
      );
      await create(ADMIN, { lang: 'uk' });
      await pick('read');
      saveButton()!.click();
      await settle();
      expect(q('mcp-save-error')!.textContent).toContain(uk.mcp.error.forbidden);
      expect(el().textContent).not.toContain('policy X');
    });

    it('removes itself when the save learns MCP is off on this deployment (404 0x0010000F)', async () => {
      api['putServerSettings'].mockReturnValue(
        throwError(() => new HttpErrorResponse({ status: 404, error: { error: 'x', code: '0x0010000F' } })),
      );
      await create(ADMIN);
      await pick('read');
      saveButton()!.click();
      await settle();
      expect(q('mcp-server-card')).toBeNull();
    });
  });

  describe('loading', () => {
    it('removes the card when MCP is not enabled on the deployment (404 0x0010000F)', async () => {
      api['getServerSettings'].mockReturnValue(
        throwError(() => new HttpErrorResponse({ status: 404, error: { error: 'x', code: '0x0010000F' } })),
      );
      await create(OWNER);
      expect(q('mcp-server-card')).toBeNull();
    });

    it('shows a retry when the load fails', async () => {
      api['getServerSettings'].mockReturnValueOnce(
        throwError(() => new HttpErrorResponse({ status: 500, error: { error: 'db' } })),
      );
      const c = await create(OWNER);
      expect(el().textContent).toContain(en.mcp.error.serverError);
      expect(el().textContent).not.toContain('db');
      api['getServerSettings'].mockReturnValue(of(settings()));
      c.load();
      await settle();
      expect(radio('off')).not.toBeNull();
    });

    it('warns about an agent without MCP, a server without identity and a paused server', async () => {
      api['getServerSettings'].mockReturnValue(
        of(settings({ agentCapable: false, identityVerified: false, platformPaused: true })),
      );
      await create(OWNER);
      expect(q('mcp-warn-agent')).not.toBeNull();
      expect(q('mcp-warn-identity')).not.toBeNull();
      expect(q('mcp-warn-paused')).not.toBeNull();
      expect((q('mcp-probe') as HTMLButtonElement).disabled).toBe(true);
    });
  });

  describe('the probe of the host policy', () => {
    it('shows a spinner while the agent answers (it can take up to 30 s), then the counts only', async () => {
      const pending = new Subject<McpProbeResult>();
      api['probe'].mockReturnValue(pending);
      const c = await create(OWNER);
      (q('mcp-probe') as HTMLButtonElement).click();
      await settle();
      expect(c.probing()).toBe(true);
      expect(q('mcp-probe-wait')).not.toBeNull();
      expect((q('mcp-probe') as HTMLButtonElement).disabled).toBe(true);
      // a second click while it runs asks nothing more
      c.runProbe();
      expect(api['probe']).toHaveBeenCalledTimes(1);

      pending.next(probeResult({ reason: 'mcp_fs_ok' }));
      pending.complete();
      await settle();
      expect(c.probing()).toBe(false);
      const text = q('mcp-probe-result')!.textContent!;
      expect(text).toContain(en.mcp.probe.state.ok);
      expect(text).toContain('262144');
      expect(text).toContain('1000');
    });

    it('stops waiting after the client timeout and says so; a retry is possible', async () => {
      vi.useFakeTimers();
      const never = new Subject<McpProbeResult>();
      api['probe'].mockReturnValue(never);
      const c = await create(OWNER);
      c.runProbe();
      expect(c.probing()).toBe(true);
      vi.advanceTimersByTime(MCP_PROBE_TIMEOUT_MS - 1);
      expect(c.probing()).toBe(true);
      vi.advanceTimersByTime(2);
      expect(c.probing()).toBe(false);
      expect(c.probeError()).toBe(en.mcp.probe.timeout);
      expect(c.statusText()).toBe(en.mcp.probe.timeout);

      api['probe'].mockReturnValue(of(probeResult()));
      c.runProbe();
      expect(c.probing()).toBe(false);
      expect(c.probe()?.state).toBe('ok');
      expect(c.probeError()).toBe('');
    });

    it('maps the agent errors: 409 too old, 502 offline, 504 no answer', async () => {
      const c = await create(OWNER);
      for (const [status, code, key] of [
        [409, '0x00100010', 'agentTooOld'],
        [502, '0x000D0011', 'agentOffline'],
        [504, undefined, 'agentUnreachable'],
      ] as const) {
        api['probe'].mockReturnValue(
          throwError(() => new HttpErrorResponse({ status, error: code ? { error: 'x', code } : { error: 'x' } })),
        );
        c.runProbe();
        expect(c.probeError()).toBe(en.mcp.error[key]);
      }
    });

    it('shows no path and no text the agent made up: only a mcp_fs_ word of the reason', async () => {
      api['probe'].mockReturnValue(
        of(probeResult({ state: 'error', reason: '<script>alert(1)</script> /etc/shadow', rootCount: null })),
      );
      const c = await create(OWNER);
      c.runProbe();
      await settle();
      const text = q('mcp-probe-result')!.textContent!;
      expect(text).not.toContain('script');
      expect(text).not.toContain('/etc');
      expect(text).toContain(en.mcp.probe.state.error);

      api['probe'].mockReturnValue(of(probeResult({ state: 'disabled', reason: 'mcp_fs_disabled', rootCount: null })));
      c.runProbe();
      await settle();
      expect(q('mcp-probe-result')!.textContent).toContain('mcp_fs_disabled');
      expect(q('mcp-probe-result')!.textContent).toContain(en.mcp.probe.disabledHint);
    });

    it('cancels the request when the card is destroyed', async () => {
      const pending = new Subject<McpProbeResult>();
      api['probe'].mockReturnValue(pending);
      const c = await create(OWNER);
      c.runProbe();
      expect(pending.observed).toBe(true);
      fixture.destroy();
      expect(pending.observed).toBe(false);
    });
  });

  describe('accessibility', () => {
    it('labels the roots box, groups the modes in a fieldset with a legend and has a polite live region', async () => {
      await create(OWNER);
      const label = el().querySelector<HTMLLabelElement>('label[for]');
      const labelled = Array.from(el().querySelectorAll<HTMLLabelElement>('label[for]')).map((l) => l.htmlFor);
      expect(label).not.toBeNull();
      expect(labelled).toContain(roots()!.id);
      expect(el().querySelector('fieldset legend')).not.toBeNull();
      const live = el().querySelector('[aria-live="polite"][role="status"]');
      expect(live).not.toBeNull();
    });

    it('announces the result of a save in the live region and marks an invalid roots box', async () => {
      api['putServerSettings'].mockReturnValue(of(settings({ mode: 'read' })));
      await create(OWNER);
      await type(roots()!, 'bad');
      expect(roots()!.getAttribute('aria-invalid')).toBe('true');
      await type(roots()!, '/ok');
      expect(roots()!.getAttribute('aria-invalid')).toBeNull();
      await pick('read');
      saveButton()!.click();
      await settle();
      expect(el().querySelector('[aria-live="polite"]')!.textContent).toContain(en.mcp.server.saved);
    });
  });

  describe('texts', () => {
    it('renders in Ukrainian too (every key the card shows exists in uk.json)', async () => {
      api['getServerSettings'].mockReturnValue(
        of(settings({ agentCapable: false, identityVerified: false, platformPaused: true })),
      );
      await create(OWNER, { lang: 'uk' });
      const text = el().textContent!;
      expect(text).toContain(uk.mcp.server.title);
      expect(text).toContain(uk.mcp.server.warnAgent);
      expect(text).not.toContain('mcp.');
    });
  });
});
