import { Subject } from 'rxjs';
import { NzModalRef } from 'ng-zorro-antd/modal';
import { DIALOG_MOTION_GRACE_MS, focusDialogControl, guardDialogMotion, prefersReducedMotion } from './dialog-a11y';

/**
 * VEZHA-208 S7c-5 (QA4-4): `prefersReducedMotion` and `guardDialogMotion` against a stand-in for ng-zorro's container (a host
 * element with the `.ant-modal` box inside it). The real container and the real dialogs are in
 * `features/notification-channels/notification-channels.s7c5.spec.ts`.
 *
 * Planted failures (each turns a case red): the enter branch removed; the leave branch removed; the check of the enter class
 * dropped (the end event is delivered to a dialog that already entered); the check that the dialog is still in the page
 * dropped; the timers not cleared when the dialog closes; the grace ignored.
 */
describe('prefersReducedMotion', () => {
  const saved = Object.getOwnPropertyDescriptor(window, 'matchMedia');
  afterEach(() => {
    if (saved) Object.defineProperty(window, 'matchMedia', saved);
    else delete (window as unknown as Record<string, unknown>)['matchMedia'];
  });
  const stub = (impl: (query: string) => unknown): void => {
    Object.defineProperty(window, 'matchMedia', { configurable: true, writable: true, value: impl });
  };

  it('is false where matchMedia does not exist', () => {
    delete (window as unknown as Record<string, unknown>)['matchMedia'];
    expect(prefersReducedMotion()).toBe(false);
  });

  it('asks for the reduce preference and says what the system says', () => {
    const asked: string[] = [];
    stub((query) => {
      asked.push(query);
      return { matches: true };
    });
    expect(prefersReducedMotion()).toBe(true);
    expect(asked).toEqual(['(prefers-reduced-motion: reduce)']);
    stub(() => ({ matches: false }));
    expect(prefersReducedMotion()).toBe(false);
  });

  it('is false when matchMedia throws or answers something odd', () => {
    stub(() => {
      throw new Error('blocked');
    });
    expect(prefersReducedMotion()).toBe(false);
    stub(() => null);
    expect(prefersReducedMotion()).toBe(false);
    stub(() => ({}));
    expect(prefersReducedMotion()).toBe(false);
  });
});

describe('focusDialogControl', () => {
  let host: HTMLElement;
  let cancel: HTMLButtonElement;
  let ok: HTMLButtonElement;
  let outside: HTMLButtonElement;
  const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));
  const ref = (el: unknown): NzModalRef => ({ getElement: () => el }) as unknown as NzModalRef;

  beforeEach(() => {
    host = document.createElement('div');
    host.tabIndex = -1;
    cancel = document.createElement('button');
    cancel.setAttribute('cdkFocusInitial', '');
    ok = document.createElement('button');
    host.append(cancel, ok);
    outside = document.createElement('button');
    document.body.append(host, outside);
  });
  afterEach(() => {
    host.remove();
    outside.remove();
  });

  it('moves the focus from the dialog container to the control (ng-zorro focuses the container in the next frame)', async () => {
    // ng-zorro's frame callback comes first and takes the focus to the container; ours is registered after it
    requestAnimationFrame(() => host.focus());
    focusDialogControl(ref(host), '[cdkfocusinitial]');
    await sleep(80);
    expect(document.activeElement).toBe(cancel);
  });

  it('moves the focus from the page to the control when something outside the dialog holds it', async () => {
    outside.focus();
    focusDialogControl(ref(host), '[cdkfocusinitial]');
    await sleep(80);
    expect(document.activeElement).toBe(cancel);
  });

  it('leaves the focus where the person already put it inside the dialog', async () => {
    ok.focus();
    focusDialogControl(ref(host), '[cdkfocusinitial]');
    await sleep(80);
    expect(document.activeElement).toBe(ok);
  });

  it('does nothing for a selector that finds nothing, and is safe with no ref or no element', async () => {
    host.focus();
    focusDialogControl(ref(host), '.nope');
    focusDialogControl(null, '[cdkfocusinitial]');
    focusDialogControl(undefined, '[cdkfocusinitial]');
    focusDialogControl(ref(null), '[cdkfocusinitial]');
    focusDialogControl(ref({}), '[cdkfocusinitial]');
    await sleep(80);
    expect(document.activeElement).toBe(host);
  });
});

describe('guardDialogMotion', () => {
  const GRACE = 40;
  let host: HTMLElement;
  let box: HTMLElement;
  let afterClose: Subject<unknown>;
  let ends: number;
  const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

  function ref(el: HTMLElement | null = host): NzModalRef {
    return { getElement: () => el, afterClose } as unknown as NzModalRef;
  }

  beforeEach(() => {
    host = document.createElement('div');
    box = document.createElement('div');
    box.className = 'ant-modal';
    host.appendChild(box);
    document.body.appendChild(host);
    afterClose = new Subject<unknown>();
    ends = 0;
    box.addEventListener('animationend', () => {
      ends++;
    });
  });
  afterEach(() => {
    afterClose.next(undefined);
    host.remove();
  });

  it('the grace is 600 ms', () => {
    expect(DIALOG_MOTION_GRACE_MS).toBe(600);
  });

  it('ENTER that never ends: the end event is delivered once, after the grace and not before', async () => {
    box.classList.add('ant-zoom-enter');
    guardDialogMotion(ref(), GRACE);
    await sleep(GRACE / 2);
    expect(ends, 'before the grace').toBe(0);
    await sleep(GRACE + 60);
    expect(ends).toBe(1);
  });

  it('ENTER that ended (the class is gone): nothing is delivered', async () => {
    box.classList.add('ant-zoom-enter');
    guardDialogMotion(ref(), GRACE);
    box.classList.remove('ant-zoom-enter');
    await sleep(GRACE * 3);
    expect(ends).toBe(0);
  });

  it('a dialog with no animation at all (no enter class ever): nothing is delivered', async () => {
    guardDialogMotion(ref(), GRACE);
    await sleep(GRACE * 3);
    expect(ends).toBe(0);
  });

  it('LEAVE that never ends: the end event is delivered after the grace from the moment the leave class appears', async () => {
    guardDialogMotion(ref(), GRACE);
    box.classList.add('ant-zoom-leave', 'ant-zoom-leave-active');
    await sleep(GRACE / 2);
    expect(ends).toBe(0);
    await sleep(GRACE + 60);
    expect(ends).toBe(1);
  });

  it('LEAVE that ended before the grace (the dialog is out of the page): nothing is delivered', async () => {
    guardDialogMotion(ref(), GRACE);
    box.classList.add('ant-zoom-leave');
    await sleep(5);
    host.remove();
    await sleep(GRACE * 3);
    expect(ends).toBe(0);
  });

  it('the leave class is noticed when the box was not in the page yet at the call', async () => {
    host.removeChild(box);
    guardDialogMotion(ref(), GRACE);
    host.appendChild(box);
    box.classList.add('ant-zoom-leave');
    await sleep(GRACE * 3);
    expect(ends).toBe(1);
  });

  it('a close that finishes by itself clears the timers: nothing is delivered afterwards', async () => {
    box.classList.add('ant-zoom-enter');
    guardDialogMotion(ref(), GRACE);
    afterClose.next(undefined);
    await sleep(GRACE * 3);
    expect(ends).toBe(0);
    box.classList.add('ant-zoom-leave');
    await sleep(GRACE * 3);
    expect(ends, 'the watch ended with the dialog').toBe(0);
  });

  it('is safe with no ref, no element, or something that is not an element', () => {
    expect(() => guardDialogMotion(null, GRACE)).not.toThrow();
    expect(() => guardDialogMotion(undefined, GRACE)).not.toThrow();
    expect(() => guardDialogMotion(ref(null), GRACE)).not.toThrow();
    expect(() => guardDialogMotion({ getElement: () => ({}) } as unknown as NzModalRef, GRACE)).not.toThrow();
    expect(() => guardDialogMotion({} as unknown as NzModalRef, GRACE)).not.toThrow();
  });
});
