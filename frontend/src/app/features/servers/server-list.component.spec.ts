import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, ComponentRef } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter, Router } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { MatSnackBar } from '@angular/material/snack-bar';
import { MatDialog } from '@angular/material/dialog';
import { ServerListComponent } from './server-list.component';
import { ServerService } from '../../core/api/server.service';
import { Server, OtpResponse } from '../../core/models/server.model';

describe('ServerListComponent', () => {
  let component: ServerListComponent;
  let fixture: ComponentFixture<ServerListComponent>;
  let componentRef: ComponentRef<ServerListComponent>;
  let serverServiceSpy: any;
  let snackBarSpy: any;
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
    snackBarSpy = { open: vi.fn() };
    serverServiceSpy.getByCluster.mockReturnValue(of(mockServers));

    await TestBed.configureTestingModule({
      imports: [ServerListComponent],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: ServerService, useValue: serverServiceSpy },
        { provide: MatSnackBar, useValue: snackBarSpy },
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
    expect(serverServiceSpy.getByCluster).toHaveBeenCalledWith('cluster-1');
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
    expect(router.navigate).toHaveBeenCalledWith(['/servers', 'server-1']);
  });

  it('should navigate to live view and stop propagation', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    const event = new Event('click');
    vi.spyOn(event, 'stopPropagation');

    component.navigateToLiveView('server-1', event);

    expect(event.stopPropagation).toHaveBeenCalled();
    expect(router.navigate).toHaveBeenCalledWith(['/live-view', 'server-1']);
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

    expect(snackBarSpy.open).toHaveBeenCalledWith('Rate limited', 'Close', { duration: 5000 });
  });

  it('should generate reconnect OTP and stop propagation', () => {
    serverServiceSpy.generateReconnectOtp.mockReturnValue(of(mockOtp));
    const event = new Event('click');
    vi.spyOn(event, 'stopPropagation');

    component.generateReconnectOtp('server-1', event);

    expect(event.stopPropagation).toHaveBeenCalled();
    expect(serverServiceSpy.generateReconnectOtp).toHaveBeenCalledWith('server-1');
    expect(component.otpResult()).toEqual(mockOtp);
  });

  it('should handle reconnect OTP error', () => {
    const httpError = new HttpErrorResponse({
      error: { error: 'Server not found' },
      status: 404,
      statusText: 'Not Found',
    });
    serverServiceSpy.generateReconnectOtp.mockReturnValue(throwError(() => httpError));
    const event = new Event('click');
    vi.spyOn(event, 'stopPropagation');

    component.generateReconnectOtp('server-1', event);

    expect(snackBarSpy.open).toHaveBeenCalledWith('Server not found', 'Close', { duration: 5000 });
  });

  it('should handle empty server list', () => {
    serverServiceSpy.getByCluster.mockReturnValue(of([]));
    component.ngOnInit();
    expect(component.servers()).toEqual([]);
  });
});
