import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, ComponentRef } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter, Router } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { NzModalService } from 'ng-zorro-antd/modal';
import { TranslateModule } from '@ngx-translate/core';
import { ServerListComponent } from './server-list.component';
import { ServerService } from '../../core/api/server.service';
import { Server, OtpResponse } from '../../core/models/server.model';

describe('ServerListComponent', () => {
  let component: ServerListComponent;
  let fixture: ComponentFixture<ServerListComponent>;
  let componentRef: ComponentRef<ServerListComponent>;
  let serverServiceSpy: any;
  let messageSpy: any;
  let modalSpy: any;
  let router: Router;

  const mockServers: Server[] = [
    {
      id: 'server-1',
      clusterId: 'cluster-1',
      name: 'web-01',
      hostname: 'web-01.example.com',
      os: 'Linux',
      pinnedIp: '10.0.0.1',
      platformPaused: false,
      ingestMode: 'Active',
      createdAt: '2024-01-01T00:00:00Z',
      effectiveLicenseLevel: 'Level360',
      alias: null,
      agentVersion: '0.2.0',
      latestAgentVersion: '0.2.0',
      arch: 'x86_64',
      lastIp: '10.0.0.1',
    },
  ];

  const mockOtp: OtpResponse = {
    otp: '123456',
    expiresAt: '2024-01-01T01:00:00Z',
    serverId: null,
  };

  beforeEach(async () => {
    serverServiceSpy = {
      getByCluster: vi.fn(),
      generateJoinOtp: vi.fn(),
      generateReconnectOtp: vi.fn(),
    };
    messageSpy = { success: vi.fn(), error: vi.fn() };
    modalSpy = { confirm: vi.fn(), info: vi.fn() };
    serverServiceSpy.getByCluster.mockReturnValue(of(mockServers));

    await TestBed.configureTestingModule({
      imports: [ServerListComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: ServerService, useValue: serverServiceSpy },
        { provide: NzMessageService, useValue: messageSpy },
        { provide: NzModalService, useValue: modalSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(ServerListComponent);
    component = fixture.componentInstance;
    componentRef = fixture.componentRef;
    router = TestBed.inject(Router);

    componentRef.setInput('id', 'cluster-1');
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should load servers on init', () => {
    component.ngOnInit();
    expect(serverServiceSpy.getByCluster).toHaveBeenCalledWith('cluster-1', undefined);
    expect(component.servers()).toEqual(mockServers);
    expect(component.loading()).toBe(false);
  });

  it('should handle server loading error with HttpErrorResponse', () => {
    const httpError = new HttpErrorResponse({ status: 500, statusText: 'Error' });
    serverServiceSpy.getByCluster.mockReturnValue(throwError(() => httpError));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load servers: Error');
    expect(component.loading()).toBe(false);
  });

  it('should handle server loading error with generic error', () => {
    serverServiceSpy.getByCluster.mockReturnValue(throwError(() => new Error('fail')));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load servers.');
  });

  it('should navigate to server detail', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.navigateToDetail('server-1');
    expect(router.navigate).toHaveBeenCalledWith(['/clusters', 'cluster-1', 'servers', 'server-1']);
  });

  it('should navigate to live view', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));

    component.navigateToLiveView('server-1');

    expect(router.navigate).toHaveBeenCalledWith(['/clusters', 'cluster-1', 'servers', 'server-1', 'live-view']);
  });

  it('should generate join OTP', () => {
    serverServiceSpy.generateJoinOtp.mockReturnValue(of(mockOtp));

    component.generateJoinOtp();

    expect(serverServiceSpy.generateJoinOtp).toHaveBeenCalledWith('cluster-1');
    expect(component.otpResult()).toEqual(mockOtp);
  });

  it('should handle join OTP generation error', () => {
    const httpError = new HttpErrorResponse({
      error: { error: 'Rate limited' },
      status: 429,
      statusText: 'Too Many Requests',
    });
    serverServiceSpy.generateJoinOtp.mockReturnValue(throwError(() => httpError));

    component.generateJoinOtp();

    expect(messageSpy.error).toHaveBeenCalledWith('Rate limited');
  });

  it('should generate reconnect OTP', () => {
    serverServiceSpy.generateReconnectOtp.mockReturnValue(of(mockOtp));

    component.generateReconnectOtp('server-1');

    expect(serverServiceSpy.generateReconnectOtp).toHaveBeenCalledWith('cluster-1', 'server-1');
    expect(component.otpResult()).toEqual(mockOtp);
  });

  it('should handle reconnect OTP error', () => {
    const httpError = new HttpErrorResponse({
      error: { error: 'Server not found' },
      status: 404,
      statusText: 'Not Found',
    });
    serverServiceSpy.generateReconnectOtp.mockReturnValue(throwError(() => httpError));

    component.generateReconnectOtp('server-1');

    expect(messageSpy.error).toHaveBeenCalledWith('Server not found');
  });

  it('should show license modal for gated action when license below 720', () => {
    const server = mockServers[0];
    component.onGatedAction(server, 'processes');
    expect(modalSpy.info).toHaveBeenCalledWith(
      expect.objectContaining({ nzTitle: 'License Upgrade Required' }),
    );
  });

  it('should navigate for gated action when license is 720+', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    const server = { ...mockServers[0], effectiveLicenseLevel: 'Level720' };
    component.onGatedAction(server, 'processes');
    expect(router.navigate).toHaveBeenCalledWith(['/clusters', 'cluster-1', 'servers', 'server-1', 'processes']);
  });

  it('should return true for hasLicense720 with Total license', () => {
    const server = { ...mockServers[0], effectiveLicenseLevel: 'Total' };
    expect(component.hasLicense720(server)).toBe(true);
  });

  it('should return false for hasLicense720 with Level360 license', () => {
    expect(component.hasLicense720(mockServers[0])).toBe(false);
  });

  it('should handle empty server list', () => {
    serverServiceSpy.getByCluster.mockReturnValue(of([]));
    component.ngOnInit();
    expect(component.servers()).toEqual([]);
  });
});
