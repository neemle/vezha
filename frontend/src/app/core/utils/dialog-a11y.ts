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

let nextConfirmId = 0;

/**
 * VEZHA-208 S7c-4 (QA3-6): the dialog that `NzModalService.confirm` opens is `role="dialog"` with no `aria-modal`, no name
 * and no description, so a screen reader names neither the question nor its text. This marks it modal and points
 * `aria-labelledby` at the title and `aria-describedby` at the content that ng-zorro renders in it (an id is given to each
 * when it has none). The two elements exist only after the container's first render, so when they are not there yet the
 * dialog's subtree is watched until they are (and the watch ends with the dialog). Safe with no ref (a stub, a modal that
 * did not open).
 */
export function labelConfirmDialog(ref: NzModalRef | null | undefined): void {
  const el = ref?.getElement?.();
  if (!(el instanceof HTMLElement)) return;
  el.setAttribute('aria-modal', 'true');
  const wire = (): boolean => {
    const title = el.querySelector<HTMLElement>('.ant-modal-confirm-title');
    const content = el.querySelector<HTMLElement>('.ant-modal-confirm-content');
    if (title === null || content === null) return false;
    if (title.id === '') title.id = `confirm-title-${nextConfirmId++}`;
    if (content.id === '') content.id = `confirm-body-${nextConfirmId++}`;
    el.setAttribute('aria-labelledby', title.id);
    el.setAttribute('aria-describedby', content.id);
    return true;
  };
  if (wire()) return;
  const observer = new MutationObserver(() => {
    if (wire()) observer.disconnect();
  });
  observer.observe(el, { childList: true, subtree: true });
  ref?.afterClose?.subscribe?.(() => observer.disconnect());
}
