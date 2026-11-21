import { roleAllows, SERVER_ADMIN_ROLES, SERVER_MANAGER_ROLES } from './server-roles';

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
