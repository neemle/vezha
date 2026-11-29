//! VEZHA-34 D4: the role ladder, the owner standing and the incident visibility (`access`). The same cases the backend's
//! characterization file (`d4_characterization_tests.rs`) ran against the old functions, plus the combinations the standing
//! and the visibility ladder allow.

use uuid::Uuid;

use super::access::*;
use super::datetime::Timestamp;

fn some_time() -> Option<Timestamp> {
    Some(super::datetime::test_support::utc(2026, 11, 28, 12, 0, 0))
}

#[test]
fn the_rank_ladder_puts_owner_first_and_an_unknown_role_last() {
    for (role, rank) in [
        ("Owner", 1u8),
        ("Admin", 2),
        ("Manager", 3),
        ("Viewer", 4),
        ("", u8::MAX),
        ("owner", u8::MAX),
        ("OWNER", u8::MAX),
        ("admin", u8::MAX),
        (" Admin", u8::MAX),
        ("Admin ", u8::MAX),
        ("Admin\n", u8::MAX),
        ("Admin\0", u8::MAX),
        ("Superuser", u8::MAX),
        ("\u{410}dmin", u8::MAX),
        ("\u{430}dmin", u8::MAX),
        ("\u{ff21}dmin", u8::MAX),
        ("Man\u{ad}ager", u8::MAX),
    ] {
        assert_eq!(cluster_role_rank(role), rank, "{role:?}");
    }
    assert!(cluster_role_rank("Owner") < cluster_role_rank("Admin"));
    assert!(cluster_role_rank("Admin") < cluster_role_rank("Manager"));
    assert!(cluster_role_rank("Manager") < cluster_role_rank("Viewer"));
    assert!(cluster_role_rank("Viewer") < cluster_role_rank("anything else"));
}

#[test]
fn the_assignable_roles_are_viewer_manager_admin_and_never_owner() {
    for (role, valid) in [
        ("Viewer", true),
        ("Manager", true),
        ("Admin", true),
        ("Owner", false),
        ("", false),
        ("viewer", false),
        ("ADMIN", false),
        (" Viewer", false),
        ("Viewer ", false),
        ("Viewer\n", false),
        ("Viewer,Admin", false),
        ("\u{430}dmin", false),
        ("Admin\u{200b}", false),
    ] {
        assert_eq!(is_valid_cluster_role(role), valid, "{role:?}");
    }
}

#[test]
fn the_standing_of_an_owner_is_the_whole_matrix_with_deleted_before_blocked_before_paused() {
    let now = some_time();
    for present in [true, false] {
        for deleted in [None, now] {
            for blocked in [None, now] {
                for paused in [false, true] {
                    let want = if !present {
                        OwnerState::Missing
                    } else if deleted.is_some() {
                        OwnerState::Deleted
                    } else if blocked.is_some() {
                        OwnerState::Blocked
                    } else if paused {
                        OwnerState::PlatformPaused
                    } else {
                        OwnerState::Active
                    };
                    let got = OwnerState::classify(present, deleted, blocked, paused);
                    assert_eq!(got, want, "{present} {deleted:?} {blocked:?} {paused}");
                    assert_eq!(got.may_run_agents(), want == OwnerState::Active);
                    assert_eq!(
                        got.hides_cluster_from_members(),
                        want == OwnerState::Deleted
                    );
                    for is_admin in [false, true] {
                        let standing = OwnerStanding {
                            state: got,
                            is_admin,
                        };
                        assert_eq!(standing.exists(), want != OwnerState::Missing);
                        assert_eq!(
                            standing.is_live(),
                            !matches!(want, OwnerState::Missing | OwnerState::Deleted)
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn the_log_words_of_the_standings() {
    for (state, label) in [
        (OwnerState::Active, "active"),
        (OwnerState::Deleted, "deleted"),
        (OwnerState::Blocked, "blocked"),
        (OwnerState::PlatformPaused, "platform-paused"),
        (OwnerState::Missing, "missing"),
    ] {
        assert_eq!(state.label(), label);
    }
}

#[test]
fn a_viewer_sees_global_incidents_a_manager_its_own_scope_and_everyone_else_all() {
    let user = Uuid::from_u128(0x1234_5678_9abc_def0_1234_5678_9abc_def0);
    for (role, want) in [
        ("Viewer", IncidentVisibility::GlobalOnly),
        ("Manager", IncidentVisibility::ManagerScope(user)),
        ("Admin", IncidentVisibility::All),
        ("Owner", IncidentVisibility::All),
        ("viewer", IncidentVisibility::All),
        ("manager", IncidentVisibility::All),
        ("Viewer ", IncidentVisibility::All),
        ("", IncidentVisibility::All),
        ("Superuser", IncidentVisibility::All),
    ] {
        let got = IncidentVisibility::for_role(role, user);
        assert_eq!(got, want, "{role:?}");
        assert_eq!(
            got.bound_user(),
            if role == "Manager" { Some(user) } else { None },
            "{role:?}"
        );
    }
}
