import {
  Component, inject, signal, computed, OnInit, OnDestroy,
} from '@angular/core';
import { ActivatedRoute } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { Subject, takeUntil, forkJoin } from 'rxjs';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { NzTableModule } from 'ng-zorro-antd/table';
import { NzTagModule } from 'ng-zorro-antd/tag';
import { NzButtonModule } from 'ng-zorro-antd/button';
import { NzModalModule } from 'ng-zorro-antd/modal';
import { NzFormModule } from 'ng-zorro-antd/form';
import { NzInputModule } from 'ng-zorro-antd/input';
import { NzSelectModule } from 'ng-zorro-antd/select';
import { TranslateModule } from '@ngx-translate/core';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components';
import { EmptyStateComponent } from '../../shared/components';
import { RelativeTimePipe, LocalDatetimePipe } from '../../shared/pipes';
import { PlatformAdminService } from '../../core/api/platform-admin.service';
import {
  ServerLicenseAssignment,
  IssueLicenseToServerDto,
} from '../../core/models/platform-admin.model';

const LICENSE_LEVELS = ['360', '720', 'Total'];
const DURATION_OPTIONS = [1, 3, 6, 12, 24];

@Component({
  selector: 'app-admin-server-licenses',
  standalone: true,
  imports: [
    FormsModule,
    NzCardModule,
    NzIconModule,
    NzTableModule,
    NzTagModule,
    NzButtonModule,
    NzModalModule,
    NzFormModule,
    NzInputModule,
    NzSelectModule,
    TranslateModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    RelativeTimePipe,
    LocalDatetimePipe,
  ],
  templateUrl: './admin-server-licenses.component.html',
  styleUrl: './admin-server-licenses.component.scss',
})
export class AdminServerLicensesComponent implements OnInit, OnDestroy {
  private readonly adminService = inject(PlatformAdminService);
  private readonly route = inject(ActivatedRoute);
  private readonly destroy$ = new Subject<void>();

  readonly serverId = signal('');
  readonly assignments = signal<ServerLicenseAssignment[]>([]);
  readonly loading = signal(false);
  readonly errorMessage = signal('');

  readonly licenseLevels = LICENSE_LEVELS;
  readonly durationOptions = DURATION_OPTIONS;

  // Issue license form
  readonly showIssueModal = signal(false);
  readonly issueLevel = signal('360');
  readonly issueDuration = signal(1);
  readonly issueLoading = signal(false);

  readonly computedStartDate = computed(() => {
    const active = this.assignments().filter((a) => !a.deactivatedAt);
    if (active.length === 0) return null;
    const latestEnd = active
      .map((a) => a.endDate)
      .sort()
      .pop()!;
    const d = new Date(latestEnd + 'T00:00:00Z');
    d.setUTCDate(d.getUTCDate() + 1);
    return d;
  });

  readonly hasActiveAssignment = computed(() =>
    this.assignments().some((a) => !a.deactivatedAt && !a.isPending),
  );

  // Cancel license form
  readonly showCancelModal = signal(false);
  readonly cancelTargetId = signal('');
  readonly cancelReason = signal('');
  readonly cancelComment = signal('');
  readonly cancelLoading = signal(false);

  ngOnInit(): void {
    this.route.params
      .pipe(takeUntil(this.destroy$))
      .subscribe((params) => {
        this.serverId.set(params['serverId']);
        this.loadAssignments();
      });
  }

  ngOnDestroy(): void {
    this.destroy$.next();
    this.destroy$.complete();
  }

  openIssueModal(): void {
    this.issueLevel.set('360');
    this.issueDuration.set(1);
    this.showIssueModal.set(true);
  }

  formatStartDate(): string {
    const d = this.computedStartDate();
    if (d) return d.toISOString().split('T')[0];
    return this.tomorrowUTC();
  }

  submitIssueLicense(): void {
    this.issueLoading.set(true);

    const hasActive = this.hasActiveAssignment();
    const level = this.issueLevel();
    const months = this.issueDuration();

    const startDate = this.formatStartDate();
    const endDate = this.addMonths(startDate, months);

    const mainDto: IssueLicenseToServerDto = {
      level,
      startDate,
      endDate,
    };

    if (!hasActive) {
      // Issue a 1-day license for today to allow immediate ingestion
      const today = this.todayUTC();
      const todayDto: IssueLicenseToServerDto = {
        level,
        startDate: today,
        endDate: today,
      };

      forkJoin([
        this.adminService.issueLicenseToServer(this.serverId(), todayDto),
        this.adminService.issueLicenseToServer(this.serverId(), mainDto),
      ]).subscribe({
        next: () => {
          this.issueLoading.set(false);
          this.showIssueModal.set(false);
          this.loadAssignments();
        },
        error: (err: unknown) => {
          this.issueLoading.set(false);
          if (err instanceof HttpErrorResponse) {
            this.errorMessage.set(
              `Failed to issue license: ${err.error?.message || err.statusText}`,
            );
          }
        },
      });
    } else {
      this.adminService
        .issueLicenseToServer(this.serverId(), mainDto)
        .subscribe({
          next: () => {
            this.issueLoading.set(false);
            this.showIssueModal.set(false);
            this.loadAssignments();
          },
          error: (err: unknown) => {
            this.issueLoading.set(false);
            if (err instanceof HttpErrorResponse) {
              this.errorMessage.set(
                `Failed to issue license: ${err.error?.message || err.statusText}`,
              );
            }
          },
        });
    }
  }

  openCancelModal(assignment: ServerLicenseAssignment): void {
    this.cancelTargetId.set(assignment.licenseId);
    this.cancelReason.set('');
    this.cancelComment.set('');
    this.showCancelModal.set(true);
  }

  submitCancelLicense(): void {
    this.cancelLoading.set(true);
    this.adminService
      .cancelLicense(this.cancelTargetId(), {
        reason: this.cancelReason() || undefined,
        comment: this.cancelComment() || undefined,
      })
      .subscribe({
        next: () => {
          this.cancelLoading.set(false);
          this.showCancelModal.set(false);
          this.loadAssignments();
        },
        error: (err: unknown) => {
          this.cancelLoading.set(false);
          if (err instanceof HttpErrorResponse) {
            this.errorMessage.set(
              `Failed to cancel license: ${err.error?.message || err.statusText}`,
            );
          }
        },
      });
  }

  assignmentStatus(a: ServerLicenseAssignment): string {
    if (a.deactivatedAt) return 'cancelled';
    if (a.isPending) return 'pending';
    return 'active';
  }

  statusColor(a: ServerLicenseAssignment): string {
    const s = this.assignmentStatus(a);
    if (s === 'active') return 'green';
    if (s === 'pending') return 'orange';
    return 'red';
  }

  private todayUTC(): string {
    return new Date().toISOString().split('T')[0];
  }

  private tomorrowUTC(): string {
    const d = new Date();
    d.setUTCDate(d.getUTCDate() + 1);
    return d.toISOString().split('T')[0];
  }

  private addMonths(dateStr: string, months: number): string {
    const d = new Date(dateStr + 'T00:00:00Z');
    d.setUTCMonth(d.getUTCMonth() + months);
    return d.toISOString().split('T')[0];
  }

  private loadAssignments(): void {
    this.loading.set(true);
    this.errorMessage.set('');

    this.adminService
      .getServerLicenseAssignments(this.serverId())
      .subscribe({
        next: (assignments) => {
          this.assignments.set(assignments);
          this.loading.set(false);
        },
        error: (err: unknown) => {
          this.loading.set(false);
          if (err instanceof HttpErrorResponse) {
            this.errorMessage.set(
              `Failed to load license assignments: ${err.statusText}`,
            );
          } else {
            this.errorMessage.set('Failed to load license assignments.');
          }
        },
      });
  }
}
