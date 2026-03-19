import {
  Component,
  inject,
  signal,
  computed,
  OnInit,
} from '@angular/core';
import { FormsModule } from '@angular/forms';
import { NzCardModule } from 'ng-zorro-antd/card';
import { NzInputModule } from 'ng-zorro-antd/input';
import { NzTableModule } from 'ng-zorro-antd/table';
import { NzCheckboxModule } from 'ng-zorro-antd/checkbox';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { TranslateModule } from '@ngx-translate/core';
import { NzMessageService } from 'ng-zorro-antd/message';
import { HttpErrorResponse } from '@angular/common/http';
import { LoadingSpinnerComponent, PaginatorComponent, PageEvent } from '../../shared/components';
import { PlatformAdminService } from '../../core/api/platform-admin.service';
import { GlobalGeoBlock } from '../../core/models/geo-block.model';
import { CONTINENTS, COUNTRIES, Country } from '../../core/data/countries';
import { getApiErrorMessage } from '../../core/utils/type-guards';

interface GeoRow {
  level: string;
  code: string;
  name: string;
  continent: string;
  isContinent: boolean;
}

@Component({
  selector: 'app-geo-blocks',
  standalone: true,
  imports: [
    FormsModule,
    NzCardModule,
    NzInputModule,
    NzTableModule,
    NzCheckboxModule,
    NzIconModule,
    TranslateModule,
    LoadingSpinnerComponent,
    PaginatorComponent,
  ],
  templateUrl: './geo-blocks.component.html',
  styleUrl: './geo-blocks.component.scss',
})
export class GeoBlocksComponent implements OnInit {
  private readonly adminService = inject(PlatformAdminService);
  private readonly message = inject(NzMessageService);

  readonly loading = signal(false);
  readonly blockSet = signal<Map<string, string>>(new Map());
  readonly searchTerm = signal('');
  readonly pageIndex = signal(0);
  readonly pageSize = signal(50);
  searchText = '';

  private readonly allRows: GeoRow[] = this.buildAllRows();
  private readonly countriesByContinent: Map<string, Country[]> =
    this.buildCountriesByContinent();

  readonly filteredRows = computed(() => {
    const term = this.searchTerm().toLowerCase().trim();
    if (!term) {
      return this.allRows;
    }
    return this.allRows.filter(
      (r) =>
        r.name.toLowerCase().includes(term) ||
        r.code.toLowerCase().includes(term),
    );
  });

  readonly pagedRows = computed(() => {
    const rows = this.filteredRows();
    const start = this.pageIndex() * this.pageSize();
    return rows.slice(start, start + this.pageSize());
  });

  ngOnInit(): void {
    this.loadBlocks();
  }

  onSearch(): void {
    this.searchTerm.set(this.searchText);
    this.pageIndex.set(0);
  }

  onPageChange(event: PageEvent): void {
    this.pageIndex.set(event.pageIndex);
    this.pageSize.set(event.pageSize);
  }

  isChecked(level: string, code: string, blockType: string): boolean {
    return this.blockSet().has(`${level}:${code}:${blockType}`);
  }

  isIndeterminate(
    continentCode: string,
    blockType: string,
  ): boolean {
    const countries = this.countriesByContinent.get(continentCode);
    if (!countries || countries.length === 0) return false;
    const set = this.blockSet();
    let checkedCount = 0;
    for (const c of countries) {
      if (set.has(`Country:${c.code}:${blockType}`)) {
        checkedCount++;
      }
    }
    return checkedCount > 0 && checkedCount < countries.length;
  }

  isContinentChecked(
    continentCode: string,
    blockType: string,
  ): boolean {
    const countries = this.countriesByContinent.get(continentCode);
    if (!countries || countries.length === 0) {
      return this.blockSet().has(
        `Continent:${continentCode}:${blockType}`,
      );
    }
    const set = this.blockSet();
    return countries.every((c) =>
      set.has(`Country:${c.code}:${blockType}`),
    );
  }

  onToggle(row: GeoRow, blockType: string): void {
    if (row.isContinent) {
      this.toggleContinent(row.code, blockType);
    } else {
      this.toggleSingle(row.level, row.code, blockType);
    }
  }

  private toggleContinent(
    continentCode: string,
    blockType: string,
  ): void {
    const countries = this.countriesByContinent.get(continentCode);
    if (!countries) return;

    const allChecked = this.isContinentChecked(
      continentCode,
      blockType,
    );

    if (allChecked) {
      this.deleteContinentBlock(continentCode, blockType);
      for (const c of countries) {
        this.deleteBlockIfExists('Country', c.code, blockType);
      }
    } else {
      this.createBlockIfMissing(
        'Continent',
        continentCode,
        blockType,
      );
      for (const c of countries) {
        this.createBlockIfMissing('Country', c.code, blockType);
      }
    }
  }

  private toggleSingle(
    level: string,
    code: string,
    blockType: string,
  ): void {
    const key = `${level}:${code}:${blockType}`;
    if (this.blockSet().has(key)) {
      this.deleteBlockIfExists(level, code, blockType);
    } else {
      this.createBlockIfMissing(level, code, blockType);
    }
  }

  private createBlockIfMissing(
    level: string,
    code: string,
    blockType: string,
  ): void {
    const key = `${level}:${code}:${blockType}`;
    if (this.blockSet().has(key)) return;

    this.adminService
      .createGlobalGeoBlock(level, code, blockType)
      .subscribe({
        next: (block: GlobalGeoBlock) => {
          this.blockSet.update((m) => {
            const copy = new Map(m);
            copy.set(key, block.id);
            return copy;
          });
        },
        error: (err: unknown) => {
          if (err instanceof HttpErrorResponse) {
            this.message.error(
              getApiErrorMessage(
                err.error,
                'Failed to create geo block',
              ),
            );
          }
        },
      });
  }

  private deleteBlockIfExists(
    level: string,
    code: string,
    blockType: string,
  ): void {
    const key = `${level}:${code}:${blockType}`;
    const id = this.blockSet().get(key);
    if (!id) return;

    this.adminService.deleteGlobalGeoBlock(id).subscribe({
      next: () => {
        this.blockSet.update((m) => {
          const copy = new Map(m);
          copy.delete(key);
          return copy;
        });
      },
      error: () => {
        this.message.error('Failed to delete geo block');
      },
    });
  }

  private deleteContinentBlock(
    continentCode: string,
    blockType: string,
  ): void {
    this.deleteBlockIfExists('Continent', continentCode, blockType);
  }

  private loadBlocks(): void {
    this.loading.set(true);
    this.adminService.getGlobalGeoBlocks().subscribe({
      next: (blocks: GlobalGeoBlock[]) => {
        const map = new Map<string, string>();
        for (const b of blocks) {
          map.set(`${b.level}:${b.code}:${b.blockType}`, b.id);
        }
        this.blockSet.set(map);
        this.loading.set(false);
      },
      error: () => {
        this.loading.set(false);
      },
    });
  }

  private buildAllRows(): GeoRow[] {
    const rows: GeoRow[] = [];
    for (const continent of CONTINENTS) {
      rows.push({
        level: 'Continent',
        code: continent.code,
        name: continent.name,
        continent: continent.code,
        isContinent: true,
      });
      const countries = COUNTRIES.filter(
        (c) => c.continent === continent.code,
      );
      for (const country of countries) {
        rows.push({
          level: 'Country',
          code: country.code,
          name: country.name,
          continent: continent.code,
          isContinent: false,
        });
      }
    }
    return rows;
  }

  private buildCountriesByContinent(): Map<string, Country[]> {
    const map = new Map<string, Country[]>();
    for (const continent of CONTINENTS) {
      map.set(
        continent.code,
        COUNTRIES.filter((c) => c.continent === continent.code),
      );
    }
    return map;
  }
}
