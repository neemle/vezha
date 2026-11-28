import { HttpErrorResponse } from '@angular/common/http';
import {
  AUDIT_READ_ROLES,
  explicitRoleAllows,
  MCP_FULL_OFFERED,
  MCP_FULL_ROLES,
  MCP_GRANT_ROLES,
  MCP_MANAGE_ROLES,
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

/**
 * VEZHA-25 A6: the MCP lists mirror `mcp/admin.rs` (`Need::Manage` by the ordinary ladder,
 * `Need::Grant` and `Need::GrantFull` by EXPLICIT membership; orchestrator decisions ce76b99b,
 * 28abf3c7). A platform admin and a legacy grant holder manage but never grant.
 */
describe('MCP role lists (VEZHA-25 A6)', () => {
  const me = (role: string | null, isPlatformAdmin = false) => ({ role, isPlatformAdmin });

  it('names the roles of each gate', () => {
    expect([...MCP_MANAGE_ROLES]).toEqual(['Owner', 'Admin']);
    expect([...MCP_GRANT_ROLES]).toEqual(['Owner', 'Admin']);
    expect([...MCP_FULL_ROLES]).toEqual(['Owner']);
  });

  it('does not offer full in wave A', () => {
    expect(MCP_FULL_OFFERED).toBe(false);
  });

  describe('manage (ordinary ladder: list, revoke, probe, off)', () => {
    it('lets Owner, Admin, a platform admin and a grant holder through', () => {
      expect(roleAllows(me('Owner'), MCP_MANAGE_ROLES)).toBe(true);
      expect(roleAllows(me('Admin'), MCP_MANAGE_ROLES)).toBe(true);
      expect(roleAllows(me(null, true), MCP_MANAGE_ROLES)).toBe(true);
      expect(roleAllows(null, MCP_MANAGE_ROLES, true)).toBe(true);
    });

    it('refuses Manager, Viewer, an unknown role and no answer', () => {
      expect(roleAllows(me('Manager'), MCP_MANAGE_ROLES)).toBe(false);
      expect(roleAllows(me('Viewer'), MCP_MANAGE_ROLES)).toBe(false);
      expect(roleAllows(me('admin'), MCP_MANAGE_ROLES)).toBe(false);
      expect(roleAllows(null, MCP_MANAGE_ROLES)).toBe(false);
    });
  });

  describe('explicit membership (mint, read, roots, full)', () => {
    it('lets an explicit Owner or Admin member through', () => {
      expect(explicitRoleAllows(me('Owner'), MCP_GRANT_ROLES)).toBe(true);
      expect(explicitRoleAllows(me('Admin'), MCP_GRANT_ROLES)).toBe(true);
    });

    it('does NOT let a platform admin who is not a member through (role is null)', () => {
      expect(explicitRoleAllows(me(null, true), MCP_GRANT_ROLES)).toBe(false);
    });

    it('does NOT let a platform admin who is a Viewer member through', () => {
      expect(explicitRoleAllows(me('Viewer', true), MCP_GRANT_ROLES)).toBe(false);
    });

    it('has no grant-holder path (the grant holder has no my-role answer)', () => {
      expect(explicitRoleAllows(null, MCP_GRANT_ROLES)).toBe(false);
    });

    it('refuses Manager, Viewer, lower-case and unknown roles', () => {
      for (const role of ['Manager', 'Viewer', 'admin', 'owner', '', 'Auditor']) {
        expect(explicitRoleAllows(me(role), MCP_GRANT_ROLES), role).toBe(false);
      }
    });

    it('full is the Owner alone', () => {
      expect(explicitRoleAllows(me('Owner'), MCP_FULL_ROLES)).toBe(true);
      expect(explicitRoleAllows(me('Admin'), MCP_FULL_ROLES)).toBe(false);
      expect(explicitRoleAllows(me(null, true), MCP_FULL_ROLES)).toBe(false);
    });
  });
});
