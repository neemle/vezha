import { Subject } from 'rxjs';
import { NzModalRef } from 'ng-zorro-antd/modal';
import { labelConfirmDialog, labelDialog } from './dialog-a11y';

/**
 * VEZHA-208 S7c-4 (QA3-6): `labelConfirmDialog` names and describes the dialog that `NzModalService.confirm` opens.
 * The container is the element with `role="dialog"`; the title and the content ng-zorro renders in it are what the name and
 * the description point at. The cases use a bare element standing in for the container (the page specs read the real one).
 *
 * Planted failures (each turns a case red): `aria-modal` not set; the `aria-labelledby` or `aria-describedby` pointing at
 * the wrong element; an existing id replaced; the late-render watch dropped (the "rendered later" case); the watch never
 * ended (the "closed before it rendered" case).
 */
describe('dialog accessibility helpers (VEZHA-208 S7c-4)', () => {
  const container = (rendered: boolean): HTMLElement => {
    const el = document.createElement('div');
    el.setAttribute('role', 'dialog');
    if (rendered) render(el);
    document.body.appendChild(el);
    return el;
  };
  const render = (el: HTMLElement): void => {
    el.innerHTML = '<div class="ant-modal"><span class="ant-modal-confirm-title">Delete this channel?</span><div class="ant-modal-confirm-content">This cannot be undone.</div></div>';
  };
  const refOf = (el: HTMLElement, closed = new Subject<void>()): NzModalRef => ({ getElement: () => el, afterClose: closed }) as unknown as NzModalRef;
  const tick = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 0));

  afterEach(() => {
    document.body.innerHTML = '';
  });

  describe('labelConfirmDialog', () => {
    it('marks the dialog modal, names it by its title and describes it by its content', () => {
      const el = container(true);
      labelConfirmDialog(refOf(el));
      expect(el.getAttribute('aria-modal')).toBe('true');
      const title = el.querySelector('.ant-modal-confirm-title')!;
      const content = el.querySelector('.ant-modal-confirm-content')!;
      expect(title.id).not.toBe('');
      expect(content.id).not.toBe('');
      expect(title.id).not.toBe(content.id);
      expect(el.getAttribute('aria-labelledby')).toBe(title.id);
      expect(el.getAttribute('aria-describedby')).toBe(content.id);
      // and the references resolve: the accessible name is the title text, the description the content text
      expect(document.getElementById(el.getAttribute('aria-labelledby')!)?.textContent).toBe('Delete this channel?');
      expect(document.getElementById(el.getAttribute('aria-describedby')!)?.textContent).toBe('This cannot be undone.');
    });

    it('keeps an id the elements already have', () => {
      const el = container(true);
      el.querySelector('.ant-modal-confirm-title')!.id = 'mine-title';
      el.querySelector('.ant-modal-confirm-content')!.id = 'mine-body';
      labelConfirmDialog(refOf(el));
      expect(el.getAttribute('aria-labelledby')).toBe('mine-title');
      expect(el.getAttribute('aria-describedby')).toBe('mine-body');
    });

    it('two dialogs at once get different ids (a reference never points at the other dialog)', () => {
      const a = container(true);
      const b = container(true);
      labelConfirmDialog(refOf(a));
      labelConfirmDialog(refOf(b));
      expect(a.getAttribute('aria-labelledby')).not.toBe(b.getAttribute('aria-labelledby'));
      expect(a.getAttribute('aria-describedby')).not.toBe(b.getAttribute('aria-describedby'));
    });

    it('a container that renders its title and content LATER is wired when they appear', async () => {
      const el = container(false);
      labelConfirmDialog(refOf(el));
      expect(el.getAttribute('aria-modal')).toBe('true'); // at once
      expect(el.getAttribute('aria-labelledby')).toBeNull(); // nothing to point at yet
      render(el);
      await tick();
      expect(el.getAttribute('aria-labelledby')).toBe(el.querySelector('.ant-modal-confirm-title')!.id);
      expect(el.getAttribute('aria-describedby')).toBe(el.querySelector('.ant-modal-confirm-content')!.id);
    });

    it('a container wired LATE stops watching once it has wired: a change after that does not move the references', async () => {
      const el = container(false);
      labelConfirmDialog(refOf(el));
      render(el);
      await tick();
      const wired = el.getAttribute('aria-labelledby');
      expect(wired).not.toBeNull();
      el.querySelector('.ant-modal-confirm-title')!.id = 'changed-later';
      el.appendChild(document.createElement('p')); // a mutation the watch would still see if it were alive
      await tick();
      expect(el.getAttribute('aria-labelledby')).toBe(wired);
    });

    it('does not wire half a dialog: with the title alone nothing is pointed at until the content is there too', async () => {
      const el = container(false);
      labelConfirmDialog(refOf(el));
      el.innerHTML = '<span class="ant-modal-confirm-title">T</span>';
      await tick();
      expect(el.getAttribute('aria-labelledby')).toBeNull();
      el.innerHTML += '<div class="ant-modal-confirm-content">B</div>';
      await tick();
      expect(el.getAttribute('aria-labelledby')).not.toBeNull();
      expect(el.getAttribute('aria-describedby')).not.toBeNull();
    });

    it('the watch ends with the dialog: a dialog closed before it rendered is not wired afterwards', async () => {
      const el = container(false);
      const closed = new Subject<void>();
      labelConfirmDialog(refOf(el, closed));
      closed.next();
      render(el);
      await tick();
      expect(el.getAttribute('aria-labelledby')).toBeNull();
    });

    it('the watch ends once it has wired: a later change does not move the references', async () => {
      const el = container(true);
      labelConfirmDialog(refOf(el));
      const before = el.getAttribute('aria-labelledby');
      el.querySelector('.ant-modal-confirm-title')!.id = 'changed-later';
      el.appendChild(document.createElement('p'));
      await tick();
      expect(el.getAttribute('aria-labelledby')).toBe(before);
    });

    it('is safe with no ref, a stub that has no element and a modal that did not open', () => {
      for (const ref of [undefined, null, {}, { getElement: () => undefined }, { getElement: () => null }, { getElement: () => 'x' }]) {
        expect(() => labelConfirmDialog(ref as unknown as NzModalRef | null | undefined)).not.toThrow();
      }
    });
  });

  describe('labelDialog (unchanged)', () => {
    it('names the dialog with the given text and marks it modal; safe with no ref', () => {
      const el = container(false);
      labelDialog(refOf(el), 'Add notification channel');
      expect(el.getAttribute('aria-label')).toBe('Add notification channel');
      expect(el.getAttribute('aria-modal')).toBe('true');
      expect(() => labelDialog(undefined, 'x')).not.toThrow();
    });
  });
});
