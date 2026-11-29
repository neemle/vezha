import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter, ActivatedRoute } from '@angular/router';
import { of } from 'rxjs';
import { TranslateModule } from '@ngx-translate/core';
import { AdminServerLicensesComponent } from './admin-server-licenses.component';
import { PlatformAdminService } from '../../core/api/platform-admin.service';
import {
  ServerLicenseAssignment,
  IssueLicenseToServerDto,
} from '../../core/models/platform-admin.model';

describe('AdminServerLicensesComponent (BUG-001 — license reassignment applies immediately)', () => {
  let component: AdminServerLicensesComponent;
  let fixture: ComponentFixture<AdminServerLicensesComponent>;
  let adminServiceSpy: Record<string, ReturnType<typeof vi.fn>>;

  /** The UTC date `days` from today (negative: before), as `YYYY-MM-DD`. The component judges an assignment
   *  against the real clock, so every date of a fixture is computed from it (a literal date turns the
   *  "active" fixture into an expired one on the day after it). */
  const utcDay = (days: number): string => {
    const d = new Date();
    d.setUTCDate(d.getUTCDate() + days);
    return d.toISOString().split('T')[0];
  };

  const today = utcDay(0);

  const activeAssignment: ServerLicenseAssignment = {
    id: 'a1',
    serverId: 's1',
    licenseId: 'l1',
    activatesAt: utcDay(-30),
    deactivatedAt: null,
    isPending: false,
    level: '360',
    durationMonths: 12,
    endDate: utcDay(335),
  };

  beforeEach(async () => {
    adminServiceSpy = {
      getServerLicenseAssignments: vi.fn().mockReturnValue(of([])),
      issueLicenseToServer: vi.fn().mockReturnValue(of({ id: 'new-lic' })),
      cancelLicense: vi.fn().mockReturnValue(of({})),
    };

    await TestBed.configureTestingModule({
      imports: [AdminServerLicensesComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: PlatformAdminService, useValue: adminServiceSpy },
        { provide: ActivatedRoute, useValue: { params: of({ serverId: 's1' }) } },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(AdminServerLicensesComponent);
    component = fixture.componentInstance;
    component.serverId.set('s1');
  });

  it('AC-1: formatStartDate returns today when an active assignment exists', () => {
    component.assignments.set([activeAssignment]);
    expect(component.formatStartDate()).toBe(today);
  });

  it('AC-2: formatStartDate returns today when no active assignment exists', () => {
    component.assignments.set([]);
    expect(component.formatStartDate()).toBe(today);
  });

  it('AC-3: submitIssueLicense fires exactly one POST with startDate=today and endDate=today+N months, even with an active assignment present', () => {
    component.assignments.set([activeAssignment]);
    component.issueLevel.set('Total');
    component.issueDuration.set(3);

    component.submitIssueLicense();

    expect(adminServiceSpy['issueLicenseToServer']).toHaveBeenCalledTimes(1);
    const [serverId, dto] = adminServiceSpy['issueLicenseToServer'].mock.calls[0] as [string, IssueLicenseToServerDto];
    expect(serverId).toBe('s1');
    expect(dto.level).toBe('Total');
    expect(dto.startDate).toBe(today);

    const expectedEnd = new Date(today + 'T00:00:00Z');
    expectedEnd.setUTCMonth(expectedEnd.getUTCMonth() + 3);
    expect(dto.endDate).toBe(expectedEnd.toISOString().split('T')[0]);
  });

  it('AC-3 (no active assignment): submitIssueLicense still fires exactly one POST (no two-license filler), starting today', () => {
    component.assignments.set([]);
    component.issueLevel.set('720');
    component.issueDuration.set(1);

    component.submitIssueLicense();

    expect(adminServiceSpy['issueLicenseToServer']).toHaveBeenCalledTimes(1);
    const [, dto] = adminServiceSpy['issueLicenseToServer'].mock.calls[0] as [string, IssueLicenseToServerDto];
    expect(dto.startDate).toBe(today);
  });

  it('AC-6: hasActiveAssignment signal preserved — true with active row, false otherwise', () => {
    component.assignments.set([activeAssignment]);
    expect(component.hasActiveAssignment()).toBe(true);

    component.assignments.set([{ ...activeAssignment, deactivatedAt: '2026-05-01' }]);
    expect(component.hasActiveAssignment()).toBe(false);

    component.assignments.set([]);
    expect(component.hasActiveAssignment()).toBe(false);
  });

  describe('BUG-003 — expired status', () => {
    const yesterday = utcDay(-1);

    const expiredAssignment: ServerLicenseAssignment = {
      ...activeAssignment,
      id: 'a-expired',
      endDate: yesterday,
    };

    it('AC-7: row whose endDate is before today is labelled expired with non-green colour', () => {
      expect(component.assignmentStatus(expiredAssignment)).toBe('expired');
      expect(component.statusColor(expiredAssignment)).not.toBe('green');
    });

    it('AC-8: hasActiveAssignment returns false when only expired rows are present', () => {
      component.assignments.set([expiredAssignment]);
      expect(component.hasActiveAssignment()).toBe(false);
    });

    it('AC-8: hasActiveAssignment stays true when a non-expired active row coexists with an expired one', () => {
      component.assignments.set([expiredAssignment, activeAssignment]);
      expect(component.hasActiveAssignment()).toBe(true);
    });

    it('AC-9: pre-existing branches unchanged (cancelled / pending / active)', () => {
      expect(component.assignmentStatus({ ...activeAssignment, deactivatedAt: yesterday })).toBe('cancelled');
      expect(component.assignmentStatus({ ...activeAssignment, isPending: true })).toBe('pending');
      expect(component.assignmentStatus(activeAssignment)).toBe('active');
    });
  });
});
