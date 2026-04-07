import { TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { AdminDashboardComponent } from './admin-dashboard.component';
import { WebSocketService, WebSocketConnection } from '../../core/services/websocket.service';
import { AdminDashboardSnapshot } from '../../core/models/admin-dashboard.model';
import { provideNzIconsTesting } from 'ng-zorro-antd/icon/testing';
import { TranslateModule } from '@ngx-translate/core';

class MockWebSocket {
  onopen: (() => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onmessage: ((event: MessageEvent) => void) | null = null;
  readyState = 0;
  close(): void {
    this.readyState = 3;
  }
}

describe('AdminDashboardComponent', () => {
  let component: AdminDashboardComponent;
  let mockWs: MockWebSocket;
  let connectFn: ReturnType<typeof vi.fn>;

  const mockSnapshot: AdminDashboardSnapshot = {
    totalUsers: 42,
    totalAdmins: 3,
    totalCustomers: 10,
    totalClusters: 15,
    totalServers: 120,
    onlineServers: 98,
    serversByLicense: { Level360: 40, Level720: 50, Total: 30 },
    activeTerminalSessions: 5,
    activeVncSessions: 2,
  };

  function createMockConnection(): WebSocketConnection {
    mockWs = new MockWebSocket();
    return {
      ws: mockWs as unknown as WebSocket,
      close: () => mockWs.close(),
    };
  }

  beforeEach(() => {
    connectFn = vi.fn().mockImplementation(() => createMockConnection());

    TestBed.configureTestingModule({
      imports: [AdminDashboardComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideNzIconsTesting(),
        { provide: WebSocketService, useValue: { connect: connectFn } },
      ],
    });

    const fixture = TestBed.createComponent(AdminDashboardComponent);
    component = fixture.componentInstance;
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should connect to WebSocket on init', () => {
    component.ngOnInit();
    expect(connectFn).toHaveBeenCalledWith('/api/platform-admin/dashboard');
  });

  it('should set connected to true on WebSocket open', () => {
    component.ngOnInit();
    mockWs.onopen?.();
    expect(component.connected()).toBe(true);
  });

  it('should parse and set snapshot on message', () => {
    component.ngOnInit();
    mockWs.onopen?.();
    mockWs.onmessage?.(new MessageEvent('message', { data: JSON.stringify(mockSnapshot) }));
    expect(component.snapshot()).toEqual(mockSnapshot);
  });

  it('should set connected to false on close', () => {
    component.ngOnInit();
    mockWs.onopen?.();
    expect(component.connected()).toBe(true);
    mockWs.onclose?.();
    expect(component.connected()).toBe(false);
  });

  it('should set connected to false on error', () => {
    component.ngOnInit();
    mockWs.onopen?.();
    mockWs.onerror?.();
    expect(component.connected()).toBe(false);
  });

  it('should reconnect after 3 seconds on close', () => {
    vi.useFakeTimers();
    component.ngOnInit();
    expect(connectFn).toHaveBeenCalledTimes(1);

    mockWs.onclose?.();
    vi.advanceTimersByTime(3000);

    expect(connectFn).toHaveBeenCalledTimes(2);
    component.ngOnDestroy();
    vi.useRealTimers();
  });

  it('should cleanup on destroy', () => {
    component.ngOnInit();
    mockWs.onopen?.();
    component.ngOnDestroy();

    expect(mockWs.readyState).toBe(3);
  });

  it('should start with null snapshot', () => {
    expect(component.snapshot()).toBeNull();
  });

  it('should start disconnected', () => {
    expect(component.connected()).toBe(false);
  });

  it('should not reconnect multiple times if already scheduled', () => {
    vi.useFakeTimers();
    component.ngOnInit();
    mockWs.onclose?.();
    mockWs.onclose?.();
    vi.advanceTimersByTime(3000);

    expect(connectFn).toHaveBeenCalledTimes(2);
    component.ngOnDestroy();
    vi.useRealTimers();
  });

  it('should cancel reconnect timer on destroy', () => {
    vi.useFakeTimers();
    component.ngOnInit();
    mockWs.onclose?.();
    component.ngOnDestroy();
    vi.advanceTimersByTime(3000);

    expect(connectFn).toHaveBeenCalledTimes(1);
    vi.useRealTimers();
  });
});
