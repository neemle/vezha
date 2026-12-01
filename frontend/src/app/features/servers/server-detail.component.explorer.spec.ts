import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter, Router } from '@angular/router';
import { of } from 'rxjs';
import { NzModalService } from 'ng-zorro-antd/modal';
import { NzMessageService } from 'ng-zorro-antd/message';
import { TranslateModule } from '@ngx-translate/core';
import { ServerDetailComponent } from './server-detail.component';
import { ServerService } from '../../core/api/server.service';
import { ClusterService } from '../../core/api/cluster.service';
import { McpApiService } from '../../core/api/mcp-api.service';
import { Server } from '../../core/models/server.model';

const SERVER: Server = {
  id: 'server-1',
  clusterId: 'cluster-1',
  name: 'web-01',
  hostname: 'web-01.example.com',
  os: 'Linux 5.15',
  pinnedIp: '10.0.0.1',
  platformPaused: false,
  ingestMode: 'Active',
  createdAt: '2024-01-01T00:00:00Z',
  effectiveLicenseLevel: '360',
  alias: null,
  agentVersion: '0.2.0',
  latestAgentVersion: '0.2.0',
  arch: 'x86_64',
  lastIp: '10.0.0.1',
};

describe('ServerDetailComponent: the Metric Explorer entry (VEZHA-208 S13a)', () => {
  let component: ServerDetailComponent;
  let router: Router;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [ServerDetailComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        {
          provide: ServerService,
          useValue: {
            getById: vi.fn().mockReturnValue(of(SERVER)),
            getLicenseAssignments: vi.fn().mockReturnValue(of([])),
            getLicenseLog: vi.fn().mockReturnValue(of([])),
          },
        },
        {
          provide: ClusterService,
          useValue: { getMyRole: vi.fn().mockReturnValue(of({ role: 'Owner', isPlatformAdmin: false })) },
        },
        { provide: McpApiService, useValue: { getServerSettings: vi.fn().mockReturnValue(of(null)) } },
        { provide: NzModalService, useValue: { info: vi.fn() } },
        { provide: NzMessageService, useValue: { success: vi.fn(), error: vi.fn() } },
      ],
    }).compileComponents();
    const fixture = TestBed.createComponent(ServerDetailComponent);
    fixture.componentRef.setInput('clusterId', 'cluster-1');
    fixture.componentRef.setInput('id', 'server-1');
    component = fixture.componentInstance;
    router = TestBed.inject(Router);
    vi.spyOn(router, 'navigate').mockResolvedValue(true);
  });

  it('opens the explorer of the server, next to the historical view', () => {
    component.ngOnInit();
    component.navigateToExplorer();
    expect(router.navigate).toHaveBeenCalledWith(['/clusters', 'cluster-1', 'servers', 'server-1', 'explorer']);
    component.navigateToHistorical();
    expect(router.navigate).toHaveBeenLastCalledWith(['/clusters', 'cluster-1', 'servers', 'server-1', 'historical']);
  });

  it('goes nowhere before the server is loaded', () => {
    component.navigateToExplorer();
    expect(router.navigate).not.toHaveBeenCalled();
  });
});
