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

/**
 * VEZHA-208 S7c-5 (QA4-4): whether the person asked the system for less motion. ng-zorro has no handling of
 * `prefers-reduced-motion` (its enter and leave are CSS animations, and a dialog is shown, focused and closed only when
 * the browser reports the animation's END): a dialog opened with `nzNoAnimation: true` skips both (it is shown, focused
 * and closed at once). Safe where `matchMedia` is missing (a test environment, an old browser): false.
 */
export function prefersReducedMotion(): boolean {
  try {
    return typeof window !== 'undefined' && typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches === true;
  } catch {
    return false;
  }
}

/** How long (ms) a dialog's enter or leave animation may take before the page finishes it itself. */
export const DIALOG_MOTION_GRACE_MS = 600;

/**
 * VEZHA-208 S7c-5 (QA4-4): a dialog must not depend on an animation event. ng-zorro focuses the dialog's first control
 * when the enter animation ENDS and removes the dialog when the leave animation ENDS; when the animations are switched off
 * by something other than the dialog's own option (a user style sheet, an extension, a reduced-motion rule of the page)
 * the event never comes: the dialog stays at opacity 0 with the focus on the page, and Esc "closes" a dialog that never
 * goes. This watches the dialog and, when an enter or a leave has not finished `graceMs` after it began, delivers the end
 * event ng-zorro is waiting for (its listener is on the `.ant-modal` box and reads no detail), so the dialog is shown,
 * focused on its first control (Cancel for the confirms) and closed without any animation. With real animations the end
 * event comes first and the timers find nothing to do. Safe with no ref (a stub, a modal that did not open).
 */
export function guardDialogMotion(ref: NzModalRef | null | undefined, graceMs: number = DIALOG_MOTION_GRACE_MS): void {
  const el = ref?.getElement?.();
  if (!(el instanceof HTMLElement)) return;
  const box = (): Element | null => el.querySelector('.ant-modal');
  const finish = (): void => {
    box()?.dispatchEvent(new Event('animationend'));
  };
  const timers = new Set<ReturnType<typeof setTimeout>>();
  const later = (action: () => void): void => {
    const timer = setTimeout(() => {
      timers.delete(timer);
      action();
    }, graceMs);
    timers.add(timer);
  };
  // enter: the box carries `ant-zoom-enter` until the animation has ended
  later(() => {
    if (el.isConnected && box()?.classList.contains('ant-zoom-enter')) finish();
  });
  // leave: the box gets `ant-zoom-leave` when a close begins; the dialog is gone (detached) once it has ended
  let observer: MutationObserver | null = null;
  if (typeof MutationObserver === 'function') {
    let leaving = false;
    observer = new MutationObserver(() => {
      if (leaving || !box()?.classList.contains('ant-zoom-leave')) return;
      leaving = true;
      later(() => {
        if (el.isConnected) finish();
      });
    });
    // the box may not be rendered yet and the classes are set on it: watch the dialog's subtree until it is closed
    observer.observe(el, { attributes: true, attributeFilter: ['class'], subtree: true });
  }
  ref?.afterClose?.subscribe?.(() => {
    observer?.disconnect();
    for (const timer of timers) clearTimeout(timer);
    timers.clear();
  });
}

/**
 * VEZHA-208 S7c-5 (QA4-4): the first control of a dialog that opens WITHOUT an animation. ng-zorro moves the focus to the
 * dialog's own container in the next frame (to remember what had it), and focuses the dialog's first control when the
 * enter animation ENDS; with no animation (`nzNoAnimation`) the second happens first and the first then takes the focus
 * away from it, so a confirm opened under reduced motion ended with the focus on its container instead of on Cancel.
 * A frame callback registered after the one of ng-zorro runs after it in the same frame: when the container (or something
 * outside the dialog) holds the focus then, it is moved to `selector`; a control the person already reached is left alone.
 */
export function focusDialogControl(ref: NzModalRef | null | undefined, selector: string): void {
  const el = ref?.getElement?.();
  if (!(el instanceof HTMLElement) || typeof requestAnimationFrame !== 'function') return;
  requestAnimationFrame(() => {
    const active = document.activeElement;
    if (active !== null && active !== el && el.contains(active)) return;
    el.querySelector<HTMLElement>(selector)?.focus();
  });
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
