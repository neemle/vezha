import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideZonelessChangeDetection, ComponentRef } from '@angular/core';
import { provideAnimationsAsync } from '@angular/platform-browser/animations/async';
import { PaginatorComponent, PageEvent } from './paginator.component';

describe('PaginatorComponent', () => {
  let component: PaginatorComponent;
  let fixture: ComponentFixture<PaginatorComponent>;
  let componentRef: ComponentRef<PaginatorComponent>;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [PaginatorComponent],
      providers: [
        provideZonelessChangeDetection(),
        provideAnimationsAsync(),
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(PaginatorComponent);
    component = fixture.componentInstance;
    componentRef = fixture.componentRef;
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('should have default totalItems of 0', () => {
    expect(component.totalItems()).toBe(0);
  });

  it('should have default pageSize of 50', () => {
    expect(component.pageSize()).toBe(50);
  });

  it('should have default pageIndex of 0', () => {
    expect(component.pageIndex()).toBe(0);
  });

  it('should have default pageSizeOptions', () => {
    expect(component.pageSizeOptions()).toEqual([10, 25, 50, 100]);
  });

  it('should accept custom totalItems', () => {
    componentRef.setInput('totalItems', 200);
    expect(component.totalItems()).toBe(200);
  });

  it('should accept custom pageSize', () => {
    componentRef.setInput('pageSize', 25);
    expect(component.pageSize()).toBe(25);
  });

  it('should accept custom pageIndex', () => {
    componentRef.setInput('pageIndex', 3);
    expect(component.pageIndex()).toBe(3);
  });

  it('should accept custom pageSizeOptions', () => {
    componentRef.setInput('pageSizeOptions', [5, 10, 20]);
    expect(component.pageSizeOptions()).toEqual([5, 10, 20]);
  });

  it('should emit pageChange on onPageIndex with 0-based index', () => {
    componentRef.setInput('pageSize', 25);

    let emittedEvent: PageEvent | undefined;
    component.pageChange.subscribe((event: PageEvent) => {
      emittedEvent = event;
    });

    // nz-pagination uses 1-based indexing, onPageIndex converts to 0-based
    component.onPageIndex(3);

    expect(emittedEvent).toEqual({ pageIndex: 2, pageSize: 25 });
  });

  it('should emit pageChange on onPageSize with pageIndex reset to 0', () => {
    let emittedEvent: PageEvent | undefined;
    component.pageChange.subscribe((event: PageEvent) => {
      emittedEvent = event;
    });

    component.onPageSize(100);

    expect(emittedEvent).toEqual({ pageIndex: 0, pageSize: 100 });
  });

  it('should render nz-pagination', () => {
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const paginator = compiled.querySelector('nz-pagination');
    expect(paginator).toBeTruthy();
  });
});
