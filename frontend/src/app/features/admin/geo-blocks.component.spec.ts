import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { provideHttpClient } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { of, throwError } from 'rxjs';
import { NzMessageService } from 'ng-zorro-antd/message';
import { TranslateModule } from '@ngx-translate/core';
import { GeoBlocksComponent } from './geo-blocks.component';
import { PlatformAdminService } from '../../core/api/platform-admin.service';
import { GlobalGeoBlock } from '../../core/models/geo-block.model';

describe('GeoBlocksComponent', () => {
  let component: GeoBlocksComponent;
  let fixture: ComponentFixture<GeoBlocksComponent>;
  let adminServiceSpy: any;
  let messageSpy: any;

  const mockGlobalBlocks: GlobalGeoBlock[] = [
    {
      id: 'gb-1',
      level: 'Country',
      code: 'RU',
      blockType: 'ssh',
      createdAt: '2024-01-01T00:00:00Z',
    },
    {
      id: 'gb-2',
      level: 'Continent',
      code: 'AN',
      blockType: 'vnc',
      createdAt: '2024-02-01T00:00:00Z',
    },
  ];

  beforeEach(async () => {
    adminServiceSpy = {
      getGlobalGeoBlocks: vi.fn().mockReturnValue(of(mockGlobalBlocks)),
      createGlobalGeoBlock: vi.fn(),
      deleteGlobalGeoBlock: vi.fn(),
    };
    messageSpy = { success: vi.fn(), error: vi.fn() };

    await TestBed.configureTestingModule({
      imports: [GeoBlocksComponent, TranslateModule.forRoot()],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
        provideHttpClient(),
        provideRouter([]),
        { provide: PlatformAdminService, useValue: adminServiceSpy },
        { provide: NzMessageService, useValue: messageSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(GeoBlocksComponent);
    component = fixture.componentInstance;
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should load global geo blocks on init', () => {
    component.ngOnInit();
    expect(adminServiceSpy.getGlobalGeoBlocks).toHaveBeenCalled();
    expect(component.loading()).toBe(false);
    expect(component.blockSet().size).toBe(2);
  });

  it('should populate blockSet from loaded blocks', () => {
    component.ngOnInit();
    const set = component.blockSet();
    expect(set.has('Country:RU:ssh')).toBe(true);
    expect(set.get('Country:RU:ssh')).toBe('gb-1');
    expect(set.has('Continent:AN:vnc')).toBe(true);
    expect(set.get('Continent:AN:vnc')).toBe('gb-2');
  });

  it('should handle loading error', () => {
    adminServiceSpy.getGlobalGeoBlocks.mockReturnValue(
      throwError(() => new Error('fail')),
    );
    component.ngOnInit();
    expect(component.loading()).toBe(false);
  });

  it('should check if a block exists', () => {
    component.ngOnInit();
    expect(component.isChecked('Country', 'RU', 'ssh')).toBe(true);
    expect(component.isChecked('Country', 'CN', 'ssh')).toBe(false);
  });

  it('should build rows with continents and countries', () => {
    expect(component.filteredRows().length).toBeGreaterThan(0);
    const firstRow = component.filteredRows()[0];
    expect(firstRow.isContinent).toBe(true);
    expect(firstRow.level).toBe('Continent');
  });

  it('should filter rows by search term', () => {
    component.searchText = 'Russia';
    component.onSearch();
    const filtered = component.filteredRows();
    expect(filtered.length).toBeGreaterThan(0);
    expect(filtered.some((r) => r.name === 'Russia')).toBe(true);
  });

  it('should reset page on search', () => {
    component.pageIndex.set(5);
    component.searchText = 'test';
    component.onSearch();
    expect(component.pageIndex()).toBe(0);
  });

  it('should update page on onPageChange', () => {
    component.onPageChange({ pageIndex: 3, pageSize: 25 });
    expect(component.pageIndex()).toBe(3);
    expect(component.pageSize()).toBe(25);
  });

  it('should compute pagedRows', () => {
    expect(component.pagedRows().length).toBeLessThanOrEqual(
      component.pageSize(),
    );
  });
});
