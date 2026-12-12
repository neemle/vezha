import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { of } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { LiveViewComponent } from './live-view.component';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import { Server } from '../../core/models/server.model';

/**
 * VEZHA-208 E-UX1 (e2e finding 6), the live view: a server with no licence is online with
 * `ingestMode: Active`; its agent sends nothing, so there is nothing to draw. The page says why
 * (a licence is missing) instead of opening an event stream and showing empty charts, and does not
 * call a paused server "Active".
 * Planted failures: open the stream for a licence-less server; the generic "ingest is not active"
 * text for it; the charts for a paused server.
 */
const base: Server = {
  id: 'server-1',
  clusterId: 'cluster-1',
  name: 'web-01',
  hostname: 'web-01.example.com',
  os: 'Linux',
  pinnedIp: null,
  platformPaused: false,
  ingestMode: 'Active',
  createdAt: '2026-12-05T00:00:00Z',
  effectiveLicenseLevel: '720',
  alias: null,
  agentVersion: '0.2.0',
  latestAgentVersion: '0.2.0',
  arch: 'x86_64',
  lastIp: null,
};

describe('LiveViewComponent, VEZHA-208 E-UX1', () => {
  let fixture: ComponentFixture<LiveViewComponent>;
  let getById: ReturnType<typeof vi.fn>;

  async function render(server: Server): Promise<{ el: HTMLElement; connect: ReturnType<typeof vi.fn> }> {
    getById.mockReturnValue(of(server));
    fixture = TestBed.createComponent(LiveViewComponent);
    const connect = vi.spyOn(fixture.componentInstance as unknown as { connectSSE(): void }, 'connectSSE').mockImplementation(() => undefined);
    fixture.componentRef.setInput('clusterId', 'cluster-1');
    fixture.componentRef.setInput('serverId', server.id);
    fixture.detectChanges();
    await new Promise((resolve) => setTimeout(resolve, 20)); // the page connects in a 0 ms timer after the cluster read
    await fixture.whenStable();
    fixture.detectChanges();
    return { el: fixture.nativeElement as HTMLElement, connect };
  }

  beforeEach(async () => {
    getById = vi.fn();
    await TestBed.configureTestingModule({
      imports: [LiveViewComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: ServerService, useValue: { getById } },
        {
          provide: ClusterService,
          useValue: {
            getById: vi.fn().mockReturnValue(
              of({ id: 'cluster-1', ownerId: 'o', name: 'P', offlineThresholdSeconds: 60, createdAt: '', selectedCharts: null, enabledCollectors: null }),
            ),
          },
        },
      ],
    }).compileComponents();
  });

  it('an ingesting server opens the stream and draws charts, with no "not ingesting" state', async () => {
    const { el, connect } = await render(base);
    expect(connect).toHaveBeenCalledTimes(1);
    expect(el.querySelector('[data-testid="not-ingesting"]')).toBeNull();
    expect(el.querySelector('.charts-grid')).not.toBeNull();
    expect(el.querySelector('[data-ingest-kind]')!.getAttribute('data-ingest-kind')).toBe('ingesting');
  });

  it('a server with no licence opens no stream and says a licence is missing, with the link', async () => {
    const { el, connect } = await render({ ...base, ingestBlockedReason: 'licenceRequired', effectiveLicenseLevel: '' });
    expect(connect).not.toHaveBeenCalled();
    expect(el.querySelector('.charts-grid')).toBeNull();
    const state = el.querySelector('[data-testid="not-ingesting"]')!;
    expect(state.textContent).toContain('liveView.licenceRequired');
    expect(state.textContent).toContain('liveView.licenceRequiredHint');
    expect(state.textContent).not.toContain('liveView.ingestNotActive');
    expect(el.querySelector('[data-ingest-kind]')!.getAttribute('data-ingest-kind')).toBe('licenceRequired');
    expect(el.querySelector('[data-testid="licences-link"]')).not.toBeNull();
  });

  it('a paused server and a server set to Ignore open no stream and give the generic reason', async () => {
    for (const row of [
      { ...base, platformPaused: true },
      { ...base, ingestMode: 'Ignore' },
    ]) {
      const { el, connect } = await render(row);
      expect(connect).not.toHaveBeenCalled();
      expect(el.querySelector('[data-testid="not-ingesting"]')!.textContent).toContain('liveView.ingestNotActive');
      expect(el.querySelector('[data-testid="licences-link"]')).toBeNull();
      fixture.destroy();
    }
  });
});
