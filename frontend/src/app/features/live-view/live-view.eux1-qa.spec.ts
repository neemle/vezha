import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { of, throwError } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { LiveViewComponent } from './live-view.component';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import { Server } from '../../core/models/server.model';

/**
 * VEZHA-208 E-UX1 QA: the live view has TWO places that open the event stream, one after the cluster
 * read and one in its failure fallback (the cluster read fails, the page uses the default charts).
 * The dev's cases drive the first only; a plant that removed the ingest check from the fallback
 * survived. A server that is not ingesting must open no stream on either path.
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

describe('LiveViewComponent, VEZHA-208 E-UX1 QA: the cluster read fails', () => {
  let fixture: ComponentFixture<LiveViewComponent>;

  async function render(server: Server): Promise<{ el: HTMLElement; connect: ReturnType<typeof vi.fn> }> {
    fixture = TestBed.createComponent(LiveViewComponent);
    const connect = vi
      .spyOn(fixture.componentInstance as unknown as { connectSSE(): void }, 'connectSSE')
      .mockImplementation(() => undefined);
    fixture.componentRef.setInput('clusterId', 'cluster-1');
    fixture.componentRef.setInput('serverId', server.id);
    fixture.detectChanges();
    await new Promise((resolve) => setTimeout(resolve, 20));
    await fixture.whenStable();
    fixture.detectChanges();
    return { el: fixture.nativeElement as HTMLElement, connect };
  }

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [LiveViewComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: ServerService, useValue: { getById: vi.fn() } },
        { provide: ClusterService, useValue: { getById: vi.fn().mockReturnValue(throwError(() => new Error('503'))) } },
      ],
    }).compileComponents();
  });

  function serve(server: Server): void {
    (TestBed.inject(ServerService) as unknown as { getById: ReturnType<typeof vi.fn> }).getById.mockReturnValue(of(server));
  }

  it('an ingesting server still opens its stream on the fallback path', async () => {
    serve(base);
    const { connect } = await render(base);
    expect(connect).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['no licence', { ...base, ingestBlockedReason: 'licenceRequired' as const }],
    ['paused', { ...base, platformPaused: true }],
    ['set to Ignore', { ...base, ingestMode: 'Ignore' }],
  ])('a server with %s opens no stream on the fallback path and says why', async (_label, server) => {
    serve(server);
    const { el, connect } = await render(server);
    expect(connect).not.toHaveBeenCalled();
    expect(el.querySelector('[data-testid="not-ingesting"]')).not.toBeNull();
    expect(el.querySelector('.charts-grid')).toBeNull();
  });
});
