import { Component, inject, signal, OnInit, OnDestroy } from '@angular/core';
import { Router, NavigationEnd, ActivatedRoute } from '@angular/router';
import { NzBreadCrumbModule } from 'ng-zorro-antd/breadcrumb';
import { NzIconModule } from 'ng-zorro-antd/icon';
import { RouterLink } from '@angular/router';
import { Subscription } from 'rxjs';
import { filter } from 'rxjs/operators';

export interface BreadcrumbItem {
  label: string;
  path: string | null;
}

@Component({
  selector: 'app-breadcrumb',
  standalone: true,
  imports: [NzBreadCrumbModule, NzIconModule, RouterLink],
  templateUrl: './breadcrumb.component.html',
  styleUrl: './breadcrumb.component.scss',
})
export class BreadcrumbComponent implements OnInit, OnDestroy {
  private readonly router = inject(Router);
  private readonly activatedRoute = inject(ActivatedRoute);
  private subscription: Subscription | null = null;

  readonly items = signal<BreadcrumbItem[]>([]);

  ngOnInit(): void {
    this.updateBreadcrumbs();
    this.subscription = this.router.events
      .pipe(filter((e) => e instanceof NavigationEnd))
      .subscribe(() => this.updateBreadcrumbs());
  }

  ngOnDestroy(): void {
    this.subscription?.unsubscribe();
  }

  private updateBreadcrumbs(): void {
    let route = this.activatedRoute;
    while (route.firstChild) {
      route = route.firstChild;
    }

    const data = route.snapshot.data;
    const breadcrumb = data['breadcrumb'] as string | undefined;
    const parents = data['parents'] as
      | { label: string; path: string }[]
      | undefined;
    const parent = data['parent'] as
      | { label: string; path: string }
      | undefined;

    if (!breadcrumb) {
      this.items.set([]);
      return;
    }

    const params = route.snapshot.params;
    const crumbs: BreadcrumbItem[] = [];

    if (parents) {
      for (const p of parents) {
        crumbs.push({
          label: p.label,
          path: this.resolvePath(p.path, params),
        });
      }
    } else if (parent) {
      crumbs.push({
        label: parent.label,
        path: this.resolvePath(parent.path, params),
      });
    }

    crumbs.push({ label: breadcrumb, path: null });
    this.items.set(crumbs);
  }

  private resolvePath(
    template: string,
    params: Record<string, string>,
  ): string {
    return template.replace(/:([a-zA-Z_]+)/g, (_, key) => {
      return params[key] ?? `:${key}`;
    });
  }
}
