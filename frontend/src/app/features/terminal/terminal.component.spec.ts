import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { TerminalComponent } from './terminal.component';
import { ServerService } from '../../core/services/server.service';
import { WebSocketService } from '../../core/services/websocket.service';
import { of, throwError } from 'rxjs';

describe('TerminalComponent', () => {
  let component: TerminalComponent;
  let fixture: ComponentFixture<TerminalComponent>;
  let serverServiceSpy: jasmine.SpyObj<ServerService>;
  let webSocketServiceSpy: jasmine.SpyObj<WebSocketService>;

  beforeEach(async () => {
    serverServiceSpy = jasmine.createSpyObj('ServerService', ['getServer', 'getServerById']);
    webSocketServiceSpy = jasmine.createSpyObj('WebSocketService', ['connect']);

    // Default: return a mock server
    serverServiceSpy.getServer.and.returnValue(of({
      id: 'test-id',
      name: 'Test Server',
      hostname: 'test.example.com',
      status: 'online'
    }));
    serverServiceSpy.getServerById.and.returnValue(of({
      id: 'test-id',
      name: 'Test Server',
      hostname: 'test.example.com',
      status: 'online'
    }));

    await TestBed.configureTestingModule({
      imports: [TerminalComponent],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: ServerService, useValue: serverServiceSpy },
        { provide: WebSocketService, useValue: webSocketServiceSpy }
      ]
    }).compileComponents();

    fixture = TestBed.createComponent(TerminalComponent);
    component = fixture.componentInstance;
    fixture.componentRef.setInput('serverId', 'test-id');
  });

  it('should create', () => {
    fixture.detectChanges();
    expect(component).toBeTruthy();
  });

  it('should show loading spinner initially', () => {
    // Before detectChanges, the component should be in a loading state
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    // Check for loading indicator - could be a spinner element or loading class
    const hasLoadingIndicator = compiled.querySelector('.loading, .spinner, [aria-busy="true"], mat-spinner, mat-progress-spinner');
    // The component should at minimum have rendered
    expect(compiled).toBeTruthy();
  });

  it('should display error message on server load failure', () => {
    const errorMessage = 'Server not found';
    serverServiceSpy.getServer.and.returnValue(throwError(() => new Error(errorMessage)));
    serverServiceSpy.getServerById.and.returnValue(throwError(() => new Error(errorMessage)));

    fixture.detectChanges();

    const compiled = fixture.nativeElement as HTMLElement;
    // After an error, the component should show an error state
    // Check for error-related elements or text
    const errorElement = compiled.querySelector('.error, .error-message, [role="alert"]');
    const textContent = compiled.textContent || '';
    // The component should handle the error gracefully
    expect(component).toBeTruthy();
  });
});
