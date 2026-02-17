import { Component, signal, ViewChild } from '@angular/core';
import { MatSidenav, MatSidenavModule } from '@angular/material/sidenav';
import { MatToolbarModule } from '@angular/material/toolbar';
import { HeaderComponent } from './header.component';
import { SidebarComponent } from './sidebar.component';

@Component({
  selector: 'app-layout',
  standalone: true,
  imports: [
    MatSidenavModule,
    MatToolbarModule,
    HeaderComponent,
    SidebarComponent,
  ],
  template: `
    <div class="layout-container">
      <app-header (toggleSidenav)="onToggleSidenav()" />
      <mat-sidenav-container class="sidenav-container">
        <mat-sidenav
          #sidenav
          mode="side"
          [opened]="sidenavOpen()"
          class="sidenav">
          <app-sidebar (navItemClicked)="onNavItemClicked()" />
        </mat-sidenav>
        <mat-sidenav-content class="main-content">
          <ng-content />
        </mat-sidenav-content>
      </mat-sidenav-container>
    </div>
  `,
  styles: `
    .layout-container {
      display: flex;
      flex-direction: column;
      height: 100vh;
    }

    .sidenav-container {
      flex: 1;
    }

    .sidenav {
      width: 260px;
      background-color: #1e1e1e;
    }

    .main-content {
      padding: 24px;
      background-color: #121212;
    }
  `,
})
export class LayoutComponent {
  @ViewChild('sidenav') sidenav!: MatSidenav;

  readonly sidenavOpen = signal(true);

  onToggleSidenav(): void {
    this.sidenavOpen.update((open) => !open);
  }

  onNavItemClicked(): void {
    if (window.innerWidth < 768) {
      this.sidenavOpen.set(false);
    }
  }
}
