import { Component, inject, signal, OnInit } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { MatCardModule } from '@angular/material/card';
import { MatButtonModule } from '@angular/material/button';
import { MatIconModule } from '@angular/material/icon';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { MatSnackBar, MatSnackBarModule } from '@angular/material/snack-bar';
import { MatDialog } from '@angular/material/dialog';
import { MatTableModule } from '@angular/material/table';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent } from '../../shared/components/loading-spinner.component';
import { EmptyStateComponent } from '../../shared/components/empty-state.component';
import {
  ConfirmDialogComponent,
  ConfirmDialogData,
} from '../../shared/components/confirm-dialog.component';
import { RelativeTimePipe } from '../../shared/pipes/relative-time.pipe';
import { PlatformAdminService } from '../../core/api/platform-admin.service';
import { UserLicense } from '../../core/models/platform-admin.model';
import { GeoBlock, CreateGeoBlockDto } from '../../core/models/geo-block.model';
import { getApiErrorMessage } from '../../core/utils/type-guards';

@Component({
  selector: 'app-geo-blocks',
  standalone: true,
  imports: [
    FormsModule,
    MatCardModule,
    MatButtonModule,
    MatIconModule,
    MatFormFieldModule,
    MatInputModule,
    MatSelectModule,
    MatSnackBarModule,
    MatTableModule,
    LoadingSpinnerComponent,
    EmptyStateComponent,
    RelativeTimePipe,
  ],
  template: `
    <div class="page-container">
      <div class="page-header">
        <h1>Geo Blocks</h1>
      </div>

      <mat-card class="controls-card">
        <mat-card-content>
          <div class="filter-row">
            <mat-form-field appearance="outline">
              <mat-label>Select User</mat-label>
              <mat-select [(ngModel)]="selectedUserId" (selectionChange)="onUserChange()">
                @for (user of users(); track user.id) {
                  <mat-option [value]="user.id">{{ user.name }} ({{ user.email }})</mat-option>
                }
              </mat-select>
            </mat-form-field>
          </div>
        </mat-card-content>
      </mat-card>

      @if (selectedUserId) {
        <mat-card class="create-form-card">
          <mat-card-header>
            <mat-card-title>Add Geo Block</mat-card-title>
          </mat-card-header>
          <mat-card-content>
            <form (ngSubmit)="onCreateBlock()">
              <div class="form-row">
                <mat-form-field appearance="outline">
                  <mat-label>Level</mat-label>
                  <mat-select [(ngModel)]="newBlockLevel" name="level" required>
                    <mat-option value="Continent">Continent</mat-option>
                    <mat-option value="Country">Country</mat-option>
                    <mat-option value="Subdivision">Subdivision</mat-option>
                    <mat-option value="City">City</mat-option>
                  </mat-select>
                </mat-form-field>
                <mat-form-field appearance="outline">
                  <mat-label>Code</mat-label>
                  <input matInput [(ngModel)]="newBlockCode" name="code" required
                         placeholder="e.g. US, EU, CA-ON" />
                </mat-form-field>
                <button mat-flat-button color="primary" type="submit" [disabled]="creating()">
                  Add Block
                </button>
              </div>
            </form>
          </mat-card-content>
        </mat-card>

        @if (blocksLoading()) {
          <app-loading-spinner message="Loading geo blocks..." />
        } @else if (blocks().length === 0) {
          <app-empty-state
            icon="public"
            title="No geo blocks"
            message="No geographic blocks configured for this user." />
        } @else {
          <mat-card>
            <table mat-table [dataSource]="blocks()" class="blocks-table">
              <ng-container matColumnDef="level">
                <th mat-header-cell *matHeaderCellDef>Level</th>
                <td mat-cell *matCellDef="let row">{{ row.level }}</td>
              </ng-container>

              <ng-container matColumnDef="code">
                <th mat-header-cell *matHeaderCellDef>Code</th>
                <td mat-cell *matCellDef="let row">{{ row.code }}</td>
              </ng-container>

              <ng-container matColumnDef="createdAt">
                <th mat-header-cell *matHeaderCellDef>Created</th>
                <td mat-cell *matCellDef="let row">{{ row.createdAt | relativeTime }}</td>
              </ng-container>

              <ng-container matColumnDef="actions">
                <th mat-header-cell *matHeaderCellDef>Actions</th>
                <td mat-cell *matCellDef="let row">
                  <button mat-icon-button color="warn" (click)="onDeleteBlock(row)">
                    <mat-icon>delete</mat-icon>
                  </button>
                </td>
              </ng-container>

              <tr mat-header-row *matHeaderRowDef="blockColumns"></tr>
              <tr mat-row *matRowDef="let row; columns: blockColumns"></tr>
            </table>
          </mat-card>
        }
      }
    </div>
  `,
  styles: `
    .controls-card {
      margin-bottom: 24px;
    }

    .filter-row {
      display: flex;
      gap: 16px;
    }

    .create-form-card {
      margin-bottom: 24px;
    }

    .form-row {
      display: flex;
      gap: 16px;
      align-items: center;
    }

    .blocks-table {
      width: 100%;
    }
  `,
})
export class GeoBlocksComponent implements OnInit {
  private readonly adminService = inject(PlatformAdminService);
  private readonly snackBar = inject(MatSnackBar);
  private readonly dialog = inject(MatDialog);

  readonly users = signal<UserLicense[]>([]);
  readonly blocks = signal<GeoBlock[]>([]);
  readonly loading = signal(false);
  readonly blocksLoading = signal(false);
  readonly creating = signal(false);

  selectedUserId = '';
  newBlockLevel = '';
  newBlockCode = '';

  readonly blockColumns = ['level', 'code', 'createdAt', 'actions'];

  ngOnInit(): void {
    this.loadUsers();
  }

  onUserChange(): void {
    if (this.selectedUserId) {
      this.loadBlocks();
    }
  }

  onCreateBlock(): void {
    if (!this.newBlockLevel || !this.newBlockCode || !this.selectedUserId) {
      return;
    }

    this.creating.set(true);

    const dto: CreateGeoBlockDto = {
      userId: this.selectedUserId,
      level: this.newBlockLevel,
      code: this.newBlockCode,
    };

    this.adminService.createGeoBlock(dto).subscribe({
      next: () => {
        this.creating.set(false);
        this.newBlockLevel = '';
        this.newBlockCode = '';
        this.snackBar.open('Geo block created', 'Close', { duration: 3000 });
        this.loadBlocks();
      },
      error: (err: unknown) => {
        this.creating.set(false);
        if (err instanceof HttpErrorResponse) {
          this.snackBar.open(
            getApiErrorMessage(err.error, 'Failed to create geo block'),
            'Close',
            { duration: 5000 },
          );
        }
      },
    });
  }

  onDeleteBlock(block: GeoBlock): void {
    const data: ConfirmDialogData = {
      title: 'Delete Geo Block',
      message: `Are you sure you want to delete the geo block for "${block.code}" (${block.level})?`,
      confirmLabel: 'Delete',
      cancelLabel: 'Cancel',
    };

    this.dialog
      .open(ConfirmDialogComponent, { data, width: '400px' })
      .afterClosed()
      .subscribe((confirmed: boolean | undefined) => {
        if (confirmed) {
          this.adminService.deleteGeoBlock(block.id).subscribe({
            next: () => {
              this.snackBar.open('Geo block deleted', 'Close', {
                duration: 3000,
              });
              this.loadBlocks();
            },
            error: () => {
              this.snackBar.open('Failed to delete geo block', 'Close', {
                duration: 5000,
              });
            },
          });
        }
      });
  }

  private loadUsers(): void {
    this.loading.set(true);
    this.adminService.getUsers().subscribe({
      next: (users) => {
        this.users.set(users);
        this.loading.set(false);
      },
      error: () => {
        this.loading.set(false);
      },
    });
  }

  private loadBlocks(): void {
    this.blocksLoading.set(true);
    this.adminService.getGeoBlocks(this.selectedUserId).subscribe({
      next: (blocks) => {
        this.blocks.set(blocks);
        this.blocksLoading.set(false);
      },
      error: () => {
        this.blocksLoading.set(false);
      },
    });
  }
}
