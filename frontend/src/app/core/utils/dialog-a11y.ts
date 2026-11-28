import { NzModalRef } from 'ng-zorro-antd/modal';

/**
 * ng-zorro marks the dialog's container `role="dialog"` but gives it no accessible name and no
 * `aria-modal`. This names it (the dialog's own title text) and marks it modal, so a screen reader
 * announces "<title>, dialog" when it opens. Safe with no ref (a modal that did not open).
 */
export function labelDialog(ref: NzModalRef | null | undefined, label: string): void {
  const el = ref?.getElement?.();
  if (!(el instanceof HTMLElement)) return;
  el.setAttribute('aria-label', label);
  el.setAttribute('aria-modal', 'true');
}
