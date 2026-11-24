import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { TranslateModule } from '@ngx-translate/core';
import { of } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { ServiceListComponent } from './service-list.component';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';

/**
 * VEZHA-198 / VEZHA-151 QA: ng-zorro renders a STRING modal `nzContent` as HTML (`[innerHTML]`),
 * and the name / display name of a service is read from the agent's telemetry, so the Stop AND the
 * Restart confirmation must hand the modal escaped text (the roles spec pins only the Stop one),
 * for the display name and for the unit name the page falls back to.
 */
const HOSTILE = '<img src=x onerror=alert(1)><a href="https://evil.example">click</a> & "q"';
const ESCAPED =
  '&lt;img src=x onerror=alert(1)&gt;&lt;a href=&quot;https://evil.example&quot;&gt;click&lt;/a&gt; &amp; &quot;q&quot;';

const CASE_TIMEOUT_MS = 20_000;
const WARM_UP_TIMEOUT_MS = 60_000;

describe('ServiceListComponent: agent text in a confirmation is escaped (XSS)', { timeout: CASE_TIMEOUT_MS }, () => {
  class FakeEventSource {
    static readonly CLOSED = 2;
    readyState = 0;
    onopen: (() => void) | null = null;
    onmessage: ((ev: unknown) => void) | null = null;
    onerror: (() => void) | null = null;
    close() { this.readyState = FakeEventSource.CLOSED; }
  }

  const service = (name: string, displayName: string) =>
    ({ name, displayName, status: 'running', enabled: true, description: '', isAgent: false }) as never;

  let fixture: ComponentFixture<ServiceListComponent>;
  let serverService: Record<string, ReturnType<typeof vi.fn>>;
  let modal: { confirm: ReturnType<typeof vi.fn> };

  async function open(): Promise<void> {
    modal = { confirm: vi.fn() };
    serverService = {
      getById: vi.fn().mockReturnValue(of({ id: 's1', clusterId: 'c1', name: 'srv', hostname: 'h', alias: null })),
      controlService: vi.fn().mockReturnValue(of({ success: true })),
    };
    vi.stubGlobal('EventSource', FakeEventSource);
    await TestBed.configureTestingModule({
      imports: [ServiceListComponent, TranslateModule.forRoot()],
      providers: [
        provideRouter([]),
        { provide: NzModalService, useValue: modal },
        { provide: NzMessageService, useValue: { success: vi.fn(), error: vi.fn() } },
        { provide: ServerService, useValue: serverService },
        {
          provide: ClusterService,
          useValue: { getMyRole: vi.fn().mockReturnValue(of({ role: 'Owner', isPlatformAdmin: false })) },
        },
      ],
    }).compileComponents();
    fixture = TestBed.createComponent(ServiceListComponent);
    fixture.componentRef.setInput('clusterId', 'c1');
    fixture.componentRef.setInput('serverId', 's1');
    fixture.detectChanges();
    await fixture.whenStable();
  }

  beforeAll(async () => {
    await open();
    fixture.destroy();
    TestBed.resetTestingModule();
    vi.unstubAllGlobals();
  }, WARM_UP_TIMEOUT_MS);

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    TestBed.resetTestingModule();
  });

  it('writes the service name escaped into the Stop and the Restart confirmation, whichever of display name and unit name is shown', async () => {
    await open();
    fixture.componentInstance.onStop(service('x.service', HOSTILE));
    fixture.componentInstance.onRestart(service('x.service', HOSTILE));
    // no display name: the page names the unit instead
    fixture.componentInstance.onStop(service(HOSTILE, ''));
    fixture.componentInstance.onRestart(service(HOSTILE, ''));
    expect(modal.confirm).toHaveBeenCalledTimes(4);
    const contents = modal.confirm.mock.calls.map((call) => (call[0] as { nzContent: string }).nzContent);
    expect(contents.map((c) => c.replace(/^Are you sure you want to (stop|restart) /, '')))
      .toEqual([`<b>${ESCAPED}</b>?`, `<b>${ESCAPED}</b>?`, `<b>${ESCAPED}</b>?`, `<b>${ESCAPED}</b>?`]);
    for (const html of contents) {
      const el = document.createElement('div');
      el.innerHTML = html;
      // only the <b> the page writes itself is markup, and it holds the hostile text as text
      expect(el.querySelectorAll('*').length).toBe(1);
      expect(el.querySelector('b')?.textContent).toBe(HOSTILE);
    }
  });
});
