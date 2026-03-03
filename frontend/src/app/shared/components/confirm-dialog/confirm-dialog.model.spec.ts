import { ConfirmDialogData } from './confirm-dialog.model';

describe('ConfirmDialogData', () => {
  it('should have the expected shape', () => {
    const data: ConfirmDialogData = {
      title: 'Confirm Delete',
      message: 'Are you sure?',
      confirmLabel: 'Delete',
      cancelLabel: 'Cancel',
    };

    expect(data.title).toBe('Confirm Delete');
    expect(data.message).toBe('Are you sure?');
    expect(data.confirmLabel).toBe('Delete');
    expect(data.cancelLabel).toBe('Cancel');
  });
});
