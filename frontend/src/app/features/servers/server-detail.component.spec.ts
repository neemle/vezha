import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, ComponentRef } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter, Router } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { ServerDetailComponent } from './server-detail.component';
import { ServerService } from '../../core/api/server.service';
import { Server } from '../../core/models/server.model';

describe('ServerDetailComponent', () => {
  let component: ServerDetailComponent;
  let fixture: ComponentFixture<ServerDetailComponent>;
  let componentRef: ComponentRef<ServerDetailComponent>;
  let serverServiceSpy: any;
  let router: Router;

  const mockServer: Server = {
    id: 'server-1',
    clusterId: 'cluster-1',
    name: 'web-01',
    hostname: 'web-01.example.com',
    os: 'Linux 5.15',
    pinnedIp: '10.0.0.1',
    platformPaused: false,
    ingestMode: 'Active',
    createdAt: '2024-01-01T00:00:00Z',
  };

  beforeEach(async () => {
    serverServiceSpy = { getById: vi.fn() };
    serverServiceSpy.getById.mockReturnValue(of(mockServer));

    await TestBed.configureTestingModule({
      imports: [ServerDetailComponent],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: ServerService, useValue: serverServiceSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(ServerDetailComponent);
    component = fixture.componentInstance;
    componentRef = fixture.componentRef;
    router = TestBed.inject(Router);

    componentRef.setInput('id', 'server-1');
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should load server on init', () => {
    component.ngOnInit();
    expect(serverServiceSpy.getById).toHaveBeenCalledWith('server-1');
    expect(component.server()).toEqual(mockServer);
    expect(component.loading()).toBe(false);
  });

  it('should set error message on HttpErrorResponse', () => {
    const httpError = new HttpErrorResponse({ status: 404, statusText: 'Not Found' });
    serverServiceSpy.getById.mockReturnValue(throwError(() => httpError));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load server: Not Found');
    expect(component.loading()).toBe(false);
  });

  it('should set generic error on non-HTTP error', () => {
    serverServiceSpy.getById.mockReturnValue(throwError(() => new Error('fail')));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load server.');
  });

  it('should navigate to live view', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.server.set(mockServer);

    component.navigateToLiveView();

    expect(router.navigate).toHaveBeenCalledWith(['/live-view', 'server-1']);
  });

  it('should not navigate to live view when server is null', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.server.set(null);

    component.navigateToLiveView();

    expect(router.navigate).not.toHaveBeenCalled();
  });

  it('should navigate to cluster servers', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.server.set(mockServer);

    component.navigateToClusterServers();

    expect(router.navigate).toHaveBeenCalledWith(['/servers/cluster', 'cluster-1']);
  });

  it('should not navigate to cluster servers when server is null', () => {
    vi.spyOn(router, 'navigate').mockReturnValue(Promise.resolve(true));
    component.server.set(null);

    component.navigateToClusterServers();

    expect(router.navigate).not.toHaveBeenCalled();
  });
});
