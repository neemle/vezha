import { HttpErrorResponse } from '@angular/common/http';
import {
  AUDIT_READ_ROLES,
  isGrantHolderAnswer,
  OTP_MINT_ROLES,
  REMOTE_CONTROL_ROLES,
  roleAllows,
  SERVER_ADMIN_ROLES,
  SERVER_MANAGER_ROLES,
} from './server-roles';

describe('grant holder rule and the shared lists (VEZHA-217 unification with VEZHA-227)', () => {
  it('treats only a 403 as the answer of a grant holder', () => {
    expect(isGrantHolderAnswer(new HttpErrorResponse({ status: 403 }))).toBe(true);
    expect(isGrantHolderAnswer(new HttpErrorResponse({ status: 500 }))).toBe(false);
    expect(isGrantHolderAnswer(new HttpErrorResponse({ status: 404 }))).toBe(false);
    expect(isGrantHolderAnswer(new HttpErrorResponse({ status: 0 }))).toBe(false);
    expect(isGrantHolderAnswer(new Error('network'))).toBe(false);
    expect(isGrantHolderAnswer(null)).toBe(false);
  });

  it('lets a confirmed grant holder through a gate that names Owner, with or without an answer', () => {
    expect(roleAllows(null, SERVER_ADMIN_ROLES, true)).toBe(true);
    expect(roleAllows(null, SERVER_MANAGER_ROLES, true)).toBe(true);
    expect(roleAllows(null, OTP_MINT_ROLES, true)).toBe(true);
    expect(roleAllows(null, REMOTE_CONTROL_ROLES, true)).toBe(true);
    expect(roleAllows({ role: 'Viewer', isPlatformAdmin: false }, SERVER_ADMIN_ROLES, true)).toBe(
      true,
    );
  });

  it('does not let a grant holder through a gate that does not name Owner, nor without the flag', () => {
    expect(roleAllows(null, ['Admin'], true)).toBe(false);
    expect(roleAllows(null, SERVER_ADMIN_ROLES)).toBe(false);
    expect(roleAllows(null, SERVER_ADMIN_ROLES, false)).toBe(false);
  });

  it('keeps the backend gates as Owner and Admin, and Owner, Admin and Manager', () => {
    expect([...SERVER_ADMIN_ROLES]).toEqual(['Owner', 'Admin']);
    expect([...OTP_MINT_ROLES]).toEqual(['Owner', 'Admin']);
    expect([...REMOTE_CONTROL_ROLES]).toEqual(['Owner', 'Admin']);
    expect([...SERVER_MANAGER_ROLES]).toEqual(['Owner', 'Admin', 'Manager']);
  });

  it('keeps the audit-read gate (VEZHA-207) as Owner and Admin', () => {
    expect([...AUDIT_READ_ROLES]).toEqual(['Owner', 'Admin']);
    const me = (role: string | null, isPlatformAdmin = false) => ({ role, isPlatformAdmin });
    expect(roleAllows(me('Owner'), AUDIT_READ_ROLES)).toBe(true);
    expect(roleAllows(me('Admin'), AUDIT_READ_ROLES)).toBe(true);
    expect(roleAllows(me('Manager'), AUDIT_READ_ROLES)).toBe(false);
    expect(roleAllows(me('Viewer'), AUDIT_READ_ROLES)).toBe(false);
    expect(roleAllows(me(null, true), AUDIT_READ_ROLES)).toBe(true);
  });
});

describe('roleAllows (VEZHA-217)', () => {
  const me = (role: string | null, isPlatformAdmin = false) => ({ role, isPlatformAdmin });

  it('lets Owner and Admin through the Admin gate, nobody below', () => {
    expect(roleAllows(me('Owner'), SERVER_ADMIN_ROLES)).toBe(true);
    expect(roleAllows(me('Admin'), SERVER_ADMIN_ROLES)).toBe(true);
    expect(roleAllows(me('Manager'), SERVER_ADMIN_ROLES)).toBe(false);
    expect(roleAllows(me('Viewer'), SERVER_ADMIN_ROLES)).toBe(false);
  });

  it('lets Owner, Admin and Manager through the Manager gate, not Viewer', () => {
    expect(roleAllows(me('Owner'), SERVER_MANAGER_ROLES)).toBe(true);
    expect(roleAllows(me('Admin'), SERVER_MANAGER_ROLES)).toBe(true);
    expect(roleAllows(me('Manager'), SERVER_MANAGER_ROLES)).toBe(true);
    expect(roleAllows(me('Viewer'), SERVER_MANAGER_ROLES)).toBe(false);
  });

  it('lets a platform admin through both, member or not', () => {
    expect(roleAllows(me(null, true), SERVER_ADMIN_ROLES)).toBe(true);
    expect(roleAllows(me('Viewer', true), SERVER_MANAGER_ROLES)).toBe(true);
  });

  it('refuses a caller with no role, an unknown role and no answer', () => {
    expect(roleAllows(me(null), SERVER_MANAGER_ROLES)).toBe(false);
    expect(roleAllows(me('Auditor'), SERVER_MANAGER_ROLES)).toBe(false);
    expect(roleAllows(null, SERVER_MANAGER_ROLES)).toBe(false);
  });
});
