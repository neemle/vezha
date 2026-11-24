import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { TranslateModule } from '@ngx-translate/core';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { ContainerListComponent } from './container-list.component';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';

/**
 * VEZHA-198 / VEZHA-151 QA: ng-zorro renders a STRING `message.error(...)` and a STRING modal
 * `nzContent` as HTML (`[innerHTML]`). On the container list, the text of a failed start / stop /
 * restart is the AGENT's (`result.error`, relayed by the backend) and the container name is
 * agent-reported, so each of these sinks must hand the service escaped text. The container logs
 * are shown by `{{ logsContent() }}` in a `<pre>` (Angular escapes it) and stay raw.
 */
const HOSTILE = '<img src=x onerror=alert(1)><a href="https://evil.example">click</a> & "q"';
const ESCAPED =
  '&lt;img src=x onerror=alert(1)&gt;&lt;a href=&quot;https://evil.example&quot;&gt;click&lt;/a&gt; &amp; &quot;q&quot;';

const CASE_TIMEOUT_MS = 20_000;
const WARM_UP_TIMEOUT_MS = 60_000;

describe('ContainerListComponent: agent text in a message or a modal is escaped (XSS)', { timeout: CASE_TIMEOUT_MS }, () => {
  class FakeEventSource {
    static readonly CLOSED = 2;
    readyState = 0;
    onopen: (() => void) | null = null;
    onmessage: ((ev: unknown) => void) | null = null;
    onerror: (() => void) | null = null;
    close() { this.readyState = FakeEventSource.CLOSED; }
  }

  const container = (name: string) => ({
    containerId: 'c1', name, image: 'repo/img:1', state: 'running', status: 'running', created: 0,
    stackName: '', serviceName: '', ports: [], cpuPct: 0, memoryMib: 0, memoryLimitMib: 0,
    healthStatus: '', readKibS: 0, writeKibS: 0,
  }) as never;

  let fixture: ComponentFixture<ContainerListComponent>;
  let serverService: Record<string, ReturnType<typeof vi.fn>>;
  let messages: { success: ReturnType<typeof vi.fn>; error: ReturnType<typeof vi.fn> };
  let modal: { confirm: ReturnType<typeof vi.fn> };

  async function open(): Promise<void> {
    messages = { success: vi.fn(), error: vi.fn() };
    modal = { confirm: vi.fn() };
    serverService = {
      getById: vi.fn().mockReturnValue(of({ id: 's1', clusterId: 'c1', name: 'srv', hostname: 'h', alias: null })),
      getContainerLogs: vi.fn().mockReturnValue(of({ success: true, output: 'a log line' })),
      controlContainer: vi.fn().mockReturnValue(of({ success: true })),
      pruneDockerImages: vi.fn().mockReturnValue(of({ success: true })),
    };
    vi.stubGlobal('EventSource', FakeEventSource);
    await TestBed.configureTestingModule({
      imports: [ContainerListComponent, TranslateModule.forRoot()],
      providers: [
        provideRouter([]),
        { provide: NzModalService, useValue: modal },
        { provide: NzMessageService, useValue: messages },
        { provide: ServerService, useValue: serverService },
        {
          provide: ClusterService,
          useValue: { getMyRole: vi.fn().mockReturnValue(of({ role: 'Owner', isPlatformAdmin: false })) },
        },
      ],
    }).compileComponents();
    fixture = TestBed.createComponent(ContainerListComponent);
    fixture.componentRef.setInput('clusterId', 'c1');
    fixture.componentRef.setInput('serverId', 's1');
    fixture.detectChanges();
    await fixture.whenStable();
  }

  /** What ng-zorro does with a string message or modal content: it becomes an innerHTML. */
  function expectInert(html: string): void {
    const el = document.createElement('div');
    el.innerHTML = html;
    expect(el.querySelector('img, a, script')).toBeNull();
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

  it('escapes the failure the agent reported for a start, stop or restart that ended success:false', async () => {
    await open();
    serverService['controlContainer'].mockReturnValue(of({ success: false, error: HOSTILE }));
    fixture.componentInstance.onStart(container('web'));
    expect(messages.error).toHaveBeenLastCalledWith(ESCAPED);
    expectInert(messages.error.mock.calls.at(-1)![0]);
    // no text from the agent: the fixed message naming the action
    serverService['controlContainer'].mockReturnValue(of({ success: false }));
    fixture.componentInstance.onStart(container('web'));
    expect(messages.error).toHaveBeenLastCalledWith('Container start failed');
    expect(messages.success).not.toHaveBeenCalled();
  });

  it('escapes the text of an error answer of a control call, and keeps the fixed text for a non-HTTP error', async () => {
    await open();
    serverService['controlContainer'].mockReturnValue(
      throwError(() => new HttpErrorResponse({ status: 502, error: { error: HOSTILE, code: '0x00030030' } })),
    );
    fixture.componentInstance.onStart(container('web'));
    expect(messages.error).toHaveBeenLastCalledWith(ESCAPED);
    expectInert(messages.error.mock.calls.at(-1)![0]);
    expect(fixture.componentInstance.actionLoading()).toBeNull();
    serverService['controlContainer'].mockReturnValue(throwError(() => new Error('offline')));
    fixture.componentInstance.onStart(container('web'));
    expect(messages.error).toHaveBeenLastCalledWith('Container start failed');
  });

  it('names the container escaped in the Stop and Restart confirmations, and sends the action on OK', async () => {
    await open();
    fixture.componentInstance.onStop(container(HOSTILE));
    fixture.componentInstance.onRestart(container(HOSTILE));
    expect(modal.confirm).toHaveBeenCalledTimes(2);
    const [stop, restart] = modal.confirm.mock.calls.map(
      (call) => call[0] as { nzContent: string; nzOnOk: () => void },
    );
    for (const [verb, options] of [['stop', stop], ['restart', restart]] as const) {
      expect(options.nzContent).toBe(`Are you sure you want to ${verb} <b>${ESCAPED}</b>?`);
      expectInert(options.nzContent);
      // only the <b> the page writes itself is markup
      const el = document.createElement('div');
      el.innerHTML = options.nzContent;
      expect(el.querySelectorAll('*').length).toBe(1);
      expect(el.querySelector('b')?.textContent).toBe(HOSTILE);
    }
    expect(serverService['controlContainer']).not.toHaveBeenCalled();
    stop.nzOnOk();
    restart.nzOnOk();
    expect(serverService['controlContainer'].mock.calls.map((c) => c[3])).toEqual(['stop', 'restart']);
  });

  it('shows the logs of the container as raw text for `{{ }}` (escaping them as well would show &lt;)', async () => {
    await open();
    serverService['getContainerLogs'].mockReturnValue(of({ success: true, output: HOSTILE }));
    fixture.componentInstance.onViewLogs(container('web'));
    expect(fixture.componentInstance.logsContent()).toBe(HOSTILE);
    // the failure path too: the server text stays raw (the template interpolation escapes it)
    serverService['getContainerLogs'].mockReturnValue(
      throwError(() => new HttpErrorResponse({ status: 403, error: { error: HOSTILE } })),
    );
    fixture.componentInstance.refreshLogs();
    expect(fixture.componentInstance.logsContent()).toBe(HOSTILE);
  });
});
