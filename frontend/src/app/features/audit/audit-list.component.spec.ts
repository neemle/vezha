import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, ComponentRef } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { AuditListComponent } from './audit-list.component';
import { AuditService } from '../../core/api/audit.service';
import { AuditLogPage } from '../../core/models/audit-log.model';
import { PageEvent } from '../../shared/components';

// The FIRST render of this page in a worker pays the lazy-load and JIT cost, 3-10x a warm one,
// and under CPU load (cargo beside containers, load average 20+) the first rendering case
// ('should wrap a long typed command...') crossed the 5 s default. The first render is done once
// in beforeAll, outside the budget of any assertion; the cases keep a ceiling a loaded host
// cannot reach. Neither changes what is asserted.
const CASE_TIMEOUT_MS = 20_000;
const WARM_UP_TIMEOUT_MS = 60_000;

describe('AuditListComponent', { timeout: CASE_TIMEOUT_MS }, () => {
  let component: AuditListComponent;
  let fixture: ComponentFixture<AuditListComponent>;
  let componentRef: ComponentRef<AuditListComponent>;
  let auditServiceSpy: any;

  const mockPage: AuditLogPage = {
    total: 100,
    page: 1,
    pageSize: 50,
    items: [
      {
        id: 'log-1',
        actorType: 'User',
        actorId: 'user-1',
        action: 'ServerAdmit',
        resourceType: 'Server',
        resourceId: 'server-1',
        metadata: null,
        ip: '10.0.0.1',
        createdAt: '2024-01-01T00:00:00Z',
      },
    ],
  };

  beforeAll(async () => {
    await setUp();
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
    fixture.destroy();
    TestBed.resetTestingModule();
  }, WARM_UP_TIMEOUT_MS);

  beforeEach(setUp);

  async function setUp(): Promise<void> {
    auditServiceSpy = { getByCluster: vi.fn() };
    auditServiceSpy.getByCluster.mockReturnValue(of(mockPage));

    await TestBed.configureTestingModule({
      imports: [AuditListComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: AuditService, useValue: auditServiceSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(AuditListComponent);
    component = fixture.componentInstance;
    componentRef = fixture.componentRef;

    componentRef.setInput('id', 'cluster-1');
  }

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should load audit log on init', () => {
    component.ngOnInit();
    expect(auditServiceSpy.getByCluster).toHaveBeenCalledWith('cluster-1', 1, 50);
    expect(component.items()).toEqual(mockPage.items);
    expect(component.totalItems()).toBe(100);
    expect(component.loading()).toBe(false);
  });

  it('should handle loading error with HttpErrorResponse', () => {
    const httpError = new HttpErrorResponse({ status: 500, statusText: 'Error' });
    auditServiceSpy.getByCluster.mockReturnValue(throwError(() => httpError));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load audit log: Error');
    expect(component.loading()).toBe(false);
  });

  it('should handle loading error with generic error', () => {
    auditServiceSpy.getByCluster.mockReturnValue(throwError(() => new Error('fail')));

    component.ngOnInit();

    expect(component.errorMessage()).toBe('Failed to load audit log.');
  });

  it('should handle page change', () => {
    component.ngOnInit(); // initial load

    const pageEvent: PageEvent = {
      pageIndex: 1,
      pageSize: 25,
    };

    component.onPageChange(pageEvent);

    expect(component.pageIndex()).toBe(1);
    expect(component.pageSize()).toBe(25);
    // Page param is pageIndex + 1
    expect(auditServiceSpy.getByCluster).toHaveBeenCalledWith('cluster-1', 2, 25);
  });

  it('should handle empty audit log', () => {
    auditServiceSpy.getByCluster.mockReturnValue(of({
      total: 0,
      page: 1,
      pageSize: 50,
      items: [],
    }));

    component.ngOnInit();

    expect(component.items()).toEqual([]);
    expect(component.totalItems()).toBe(0);
  });

  // VEZHA-156: the terminal audit stores up to 8 KiB per row, usually without a space to break
  // at; the command must wrap inside its cell instead of widening the whole table.
  it('should wrap a long typed command inside its cell', async () => {
    const command = 'x'.repeat(8192);
    auditServiceSpy.getByCluster.mockReturnValue(of({
      ...mockPage,
      items: [{ ...mockPage.items[0], action: 'TerminalCommand', metadata: { command } }],
    }));

    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const cmd = (fixture.nativeElement as HTMLElement).querySelector('code.cmd') as HTMLElement;
    expect(cmd).not.toBeNull();
    expect(cmd.textContent).toBe(command);
    const style = getComputedStyle(cmd);
    expect(style.whiteSpace).toBe('pre-wrap');
    expect(style.overflowWrap).toBe('anywhere');
  });

  it('should start with default page size of 50', () => {
    expect(component.pageSize()).toBe(50);
  });

  it('should start with page index 0', () => {
    expect(component.pageIndex()).toBe(0);
  });
});
