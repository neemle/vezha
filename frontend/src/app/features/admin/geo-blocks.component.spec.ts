import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { MatSnackBar } from '@angular/material/snack-bar';
import { MatDialog, MatDialogRef } from '@angular/material/dialog';
import { GeoBlocksComponent } from './geo-blocks.component';
import { PlatformAdminService } from '../../core/api/platform-admin.service';
import { UserLicense } from '../../core/models/platform-admin.model';
import { GeoBlock } from '../../core/models/geo-block.model';

describe('GeoBlocksComponent', () => {
  let component: GeoBlocksComponent;
  let fixture: ComponentFixture<GeoBlocksComponent>;
  let adminServiceSpy: any;
  let snackBarSpy: any;
  let dialogSpy: any;

  const mockUsers: UserLicense[] = [
    {
      id: 'user-1',
      email: 'acme@example.com',
      name: 'Acme Corp',
      licenseLevel: 'Level360',
      licenseExpiresAt: null,
      platformPaused: false,
      ipMismatchPolicy: 'Reject',
      createdAt: '2024-01-01T00:00:00Z',
    },
  ];

  const mockBlocks: GeoBlock[] = [
    {
      id: 'block-1',
      userId: 'user-1',
      level: 'Country',
      code: 'RU',
      createdAt: '2024-01-01T00:00:00Z',
    },
    {
      id: 'block-2',
      userId: 'user-1',
      level: 'Continent',
      code: 'AS',
      createdAt: '2024-02-01T00:00:00Z',
    },
  ];

  beforeEach(async () => {
    adminServiceSpy = {
      getUsers: vi.fn(),
      getGeoBlocks: vi.fn(),
      createGeoBlock: vi.fn(),
      deleteGeoBlock: vi.fn(),
    } as any;
    snackBarSpy = { open: vi.fn() } as any;
    dialogSpy = { open: vi.fn() } as any;

    adminServiceSpy.getUsers.mockReturnValue(of(mockUsers));
    adminServiceSpy.getGeoBlocks.mockReturnValue(of(mockBlocks));

    await TestBed.configureTestingModule({
      imports: [GeoBlocksComponent],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: PlatformAdminService, useValue: adminServiceSpy },
        { provide: MatSnackBar, useValue: snackBarSpy },
        { provide: MatDialog, useValue: dialogSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(GeoBlocksComponent);
    component = fixture.componentInstance;
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should load users on init', () => {
    component.ngOnInit();
    expect(adminServiceSpy.getUsers).toHaveBeenCalled();
    expect(component.users()).toEqual(mockUsers);
    expect(component.loading()).toBe(false);
  });

  it('should handle user loading error', () => {
    adminServiceSpy.getUsers.mockReturnValue(throwError(() => new Error('fail')));
    component.ngOnInit();
    expect(component.loading()).toBe(false);
  });

  it('should load blocks on user change', () => {
    component.selectedUserId = 'user-1';
    component.onUserChange();
    expect(adminServiceSpy.getGeoBlocks).toHaveBeenCalledWith('user-1');
    expect(component.blocks()).toEqual(mockBlocks);
    expect(component.blocksLoading()).toBe(false);
  });

  it('should not load blocks when no user selected', () => {
    component.selectedUserId = '';
    component.onUserChange();
    expect(adminServiceSpy.getGeoBlocks).not.toHaveBeenCalled();
  });

  it('should handle blocks loading error', () => {
    adminServiceSpy.getGeoBlocks.mockReturnValue(throwError(() => new Error('fail')));
    component.selectedUserId = 'user-1';
    component.onUserChange();
    expect(component.blocksLoading()).toBe(false);
  });

  it('should not create block when fields are empty', () => {
    component.newBlockLevel = '';
    component.newBlockCode = '';
    component.selectedUserId = '';
    component.onCreateBlock();
    expect(adminServiceSpy.createGeoBlock).not.toHaveBeenCalled();
  });

  it('should create geo block and reload', () => {
    adminServiceSpy.createGeoBlock.mockReturnValue(of(mockBlocks[0]));
    component.selectedUserId = 'user-1';
    component.newBlockLevel = 'Country';
    component.newBlockCode = 'CN';

    component.onCreateBlock();

    expect(adminServiceSpy.createGeoBlock).toHaveBeenCalledWith({
      userId: 'user-1',
      level: 'Country',
      code: 'CN',
    });
    expect(component.creating()).toBe(false);
    expect(component.newBlockLevel).toBe('');
    expect(component.newBlockCode).toBe('');
    expect(snackBarSpy.open).toHaveBeenCalledWith('Geo block created', 'Close', { duration: 3000 });
  });

  it('should handle geo block creation error', () => {
    const httpError = new HttpErrorResponse({
      error: { error: 'Duplicate block' },
      status: 409,
      statusText: 'Conflict',
    });
    adminServiceSpy.createGeoBlock.mockReturnValue(throwError(() => httpError));
    component.selectedUserId = 'user-1';
    component.newBlockLevel = 'Country';
    component.newBlockCode = 'CN';

    component.onCreateBlock();

    expect(component.creating()).toBe(false);
    expect(snackBarSpy.open).toHaveBeenCalledWith('Duplicate block', 'Close', { duration: 5000 });
  });

  it('should open confirm dialog on delete', () => {
    const dialogRef = { afterClosed: vi.fn() } as any;
    dialogRef.afterClosed.mockReturnValue(of(true));
    dialogSpy.open.mockReturnValue(dialogRef as MatDialogRef<unknown>);
    adminServiceSpy.deleteGeoBlock.mockReturnValue(of(undefined));
    component.selectedUserId = 'user-1';

    component.onDeleteBlock(mockBlocks[0]);

    expect(dialogSpy.open).toHaveBeenCalled();
    expect(adminServiceSpy.deleteGeoBlock).toHaveBeenCalledWith('block-1');
    expect(snackBarSpy.open).toHaveBeenCalledWith('Geo block deleted', 'Close', { duration: 3000 });
  });

  it('should not delete when dialog is cancelled', () => {
    const dialogRef = { afterClosed: vi.fn() } as any;
    dialogRef.afterClosed.mockReturnValue(of(false));
    dialogSpy.open.mockReturnValue(dialogRef as MatDialogRef<unknown>);

    component.onDeleteBlock(mockBlocks[0]);

    expect(adminServiceSpy.deleteGeoBlock).not.toHaveBeenCalled();
  });

  it('should handle delete error', () => {
    const dialogRef = { afterClosed: vi.fn() } as any;
    dialogRef.afterClosed.mockReturnValue(of(true));
    dialogSpy.open.mockReturnValue(dialogRef as MatDialogRef<unknown>);
    adminServiceSpy.deleteGeoBlock.mockReturnValue(throwError(() => new Error('fail')));
    component.selectedUserId = 'user-1';

    component.onDeleteBlock(mockBlocks[0]);

    expect(snackBarSpy.open).toHaveBeenCalledWith('Failed to delete geo block', 'Close', { duration: 5000 });
  });

  it('should have correct block columns', () => {
    expect(component.blockColumns).toEqual(['level', 'code', 'createdAt', 'actions']);
  });

  it('should start with empty selectedUserId', () => {
    expect(component.selectedUserId).toBe('');
  });
});
