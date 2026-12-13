//! The per-call authorisation of MCP (VEZHA-25 A3). Plain tier: `decide` on facts, the table of
//! refusals, the licence gate. Database tier (`#[ignore]`): the acceptance criteria of the slice, each on
//! the real entry point `authorize_call` over a real Postgres: a token that is expired, revoked, whose
//! minting user is blocked, paused, deleted, removed or demoted, whose member was removed and added back,
//! whose server moved to another cluster, a platform admin and a legacy grant holder (decision Q3), a
//! server with no identity secret (Q5), the licence tiers (Q4), the modes, the grants, the limits. Each
//! starts with a call that is GRANTED, changes ONE fact, and asserts the refusal with its stable code on
//! the NEXT call; where the change can be undone the call is granted again (the control that the fact,
//! and nothing else, was the cause).
//!
//! Every database test has a database of its own and asserts no process-global counter.

use uuid::Uuid;

use crate::codes;
use crate::mcp::authz::{
    self, Denial, FS_READ, Granted, Level, Mode, Requirement, decide, licence_gate,
};
use crate::mcp::token::{self, GeneratedToken};
use crate::mcp_store_tests::World;
use vezha_application::mcp_store::{CallFacts, RevokeOutcome, TokenBrief, TokenRow};

const CLUSTER: Uuid = Uuid::from_u128(0xc1);
const SERVER: Uuid = Uuid::from_u128(0x51);

fn token_row() -> TokenRow {
    TokenRow {
        id: Uuid::from_u128(0x71),
        cluster_id: CLUSTER,
        created_by: Uuid::from_u128(0x01),
        name: "ci bot".to_string(),
        expired: false,
        revoked: false,
    }
}

/// Facts under which a read call is allowed.
fn open_facts() -> CallFacts {
    CallFacts {
        token_expired: false,
        token_revoked: false,
        user_present: true,
        user_deleted: false,
        user_blocked: false,
        user_paused: false,
        explicit_role: Some("Owner".to_string()),
        cluster_hidden: false,
        server_cluster: Some(CLUSTER),
        server_paused: false,
        server_has_identity: true,
        server_capabilities: vec!["mcp_fs_v1".to_string()],
        grant_level: Some("read".to_string()),
        grant_requires_approval: false,
        mode: Some("read".to_string()),
        full_active: false,
        roots_json: Some("[\"/var/log\"]".to_string()),
    }
}

fn decided(change: impl FnOnce(&mut CallFacts)) -> Result<Granted, Denial> {
    let mut facts = open_facts();
    change(&mut facts);
    decide(&token_row(), SERVER, &facts, FS_READ)
}

const FULL: Requirement = Requirement {
    level: Level::Full,
    capability: None,
};

// ---------------------------------------------------------------------------
// plain tier: the rules on facts
// ---------------------------------------------------------------------------

#[test]
fn facts_that_say_yes_everywhere_grant_the_call() {
    let granted = decided(|_| {}).expect("granted");
    assert_eq!(granted.token_id(), token_row().id);
    assert_eq!(granted.cluster_id(), CLUSTER);
    assert_eq!(granted.minting_user(), token_row().created_by);
    assert_eq!(granted.server_id(), SERVER);
    assert_eq!(granted.grant(), Level::Read);
    assert_eq!(granted.mode(), Mode::Read);
    assert_eq!(granted.roots_json(), Some("[\"/var/log\"]"));
}

#[test]
fn every_rule_has_its_own_refusal() {
    type Change = fn(&mut CallFacts);
    let table: [(&str, Change, Denial); 20] = [
        ("revoked", |f| f.token_revoked = true, Denial::TokenRevoked),
        ("expired", |f| f.token_expired = true, Denial::TokenExpired),
        (
            "user gone",
            |f| f.user_present = false,
            Denial::UserInactive,
        ),
        (
            "user deleted",
            |f| f.user_deleted = true,
            Denial::UserInactive,
        ),
        (
            "user blocked",
            |f| f.user_blocked = true,
            Denial::UserInactive,
        ),
        (
            "user paused",
            |f| f.user_paused = true,
            Denial::UserInactive,
        ),
        (
            "cluster hidden",
            |f| f.cluster_hidden = true,
            Denial::NotAMember,
        ),
        (
            "no explicit role",
            |f| f.explicit_role = None,
            Denial::NotAMember,
        ),
        (
            "role below Admin",
            |f| f.explicit_role = Some("Manager".to_string()),
            Denial::RoleTooLow,
        ),
        (
            "unknown role",
            |f| f.explicit_role = Some("Superuser".to_string()),
            Denial::RoleTooLow,
        ),
        (
            "server of another cluster",
            |f| f.server_cluster = Some(Uuid::from_u128(0xc2)),
            Denial::ServerNotFound,
        ),
        (
            "no server",
            |f| f.server_cluster = None,
            Denial::ServerNotFound,
        ),
        ("no grant", |f| f.grant_level = None, Denial::NotGranted),
        (
            "grant of an unknown level",
            |f| f.grant_level = Some("write".to_string()),
            Denial::NotGranted,
        ),
        (
            "grant that needs approval",
            |f| f.grant_requires_approval = true,
            Denial::ApprovalRequired,
        ),
        (
            "mode off",
            |f| f.mode = Some("off".to_string()),
            Denial::ModeOff,
        ),
        ("no settings row", |f| f.mode = None, Denial::ModeOff),
        (
            "server paused",
            |f| f.server_paused = true,
            Denial::ServerPaused,
        ),
        (
            "no identity secret",
            |f| f.server_has_identity = false,
            Denial::IdentityMissing,
        ),
        (
            "agent without the capability",
            |f| f.server_capabilities = vec!["mcp_fs_v2".to_string()],
            Denial::AgentIncapable,
        ),
    ];
    for (name, change, expected) in table {
        assert_eq!(decided(change), Err(expected), "{name}");
    }
}

#[test]
fn the_first_rule_that_fails_is_the_answer() {
    // everything is wrong at once: the order of the module comment decides
    let mut facts = open_facts();
    facts.token_revoked = true;
    facts.token_expired = true;
    facts.user_blocked = true;
    facts.explicit_role = None;
    facts.server_cluster = None;
    facts.grant_level = None;
    facts.mode = None;
    facts.server_paused = true;
    facts.server_has_identity = false;
    facts.server_capabilities.clear();
    let mut answers = Vec::new();
    let mut undo: Vec<fn(&mut CallFacts)> = vec![
        |f| f.token_revoked = false,
        |f| f.token_expired = false,
        |f| f.user_blocked = false,
        |f| f.explicit_role = Some("Owner".to_string()),
        |f| f.server_cluster = Some(CLUSTER),
        |f| f.grant_level = Some("read".to_string()),
        |f| f.mode = Some("read".to_string()),
        |f| f.server_paused = false,
        |f| f.server_has_identity = true,
        |f| f.server_capabilities = vec!["mcp_fs_v1".to_string()],
    ];
    loop {
        let answer = decide(&token_row(), SERVER, &facts, FS_READ);
        answers.push(answer.clone());
        if answer.is_ok() {
            break;
        }
        undo.remove(0)(&mut facts);
    }
    assert_eq!(
        answers
            .iter()
            .map(|a| a.as_ref().err().copied())
            .collect::<Vec<_>>(),
        vec![
            Some(Denial::TokenRevoked),
            Some(Denial::TokenExpired),
            Some(Denial::UserInactive),
            Some(Denial::NotAMember),
            Some(Denial::ServerNotFound),
            Some(Denial::NotGranted),
            Some(Denial::ModeOff),
            Some(Denial::ServerPaused),
            Some(Denial::IdentityMissing),
            Some(Denial::AgentIncapable),
            None,
        ]
    );
}

/// Decision Q3: the explicit role is the ONLY role of a token. A platform admin who is not a member and a
/// holder of a legacy `cluster_access_grants` row rank as Owner on every other gate; their facts here
/// carry no role (`repo::load_call_facts` derives none), and the call is refused.
#[test]
fn a_platform_admin_and_a_grant_holder_have_no_role_here() {
    assert_eq!(decided(|f| f.explicit_role = None), Err(Denial::NotAMember));
    // the roles that DO count, for a read call: Owner and Admin
    for role in ["Owner", "Admin"] {
        assert!(
            decided(|f| f.explicit_role = Some(role.to_string())).is_ok(),
            "{role}"
        );
    }
    for role in ["Manager", "Viewer"] {
        assert_eq!(
            decided(|f| f.explicit_role = Some(role.to_string())),
            Err(Denial::RoleTooLow),
            "{role}"
        );
    }
}

#[test]
fn full_needs_an_owner_a_full_grant_a_full_mode_and_a_time_box_that_has_not_ended() {
    let full_ok = |change: &dyn Fn(&mut CallFacts)| {
        let mut facts = open_facts();
        facts.grant_level = Some("full".to_string());
        facts.mode = Some("full".to_string());
        facts.full_active = true;
        change(&mut facts);
        decide(&token_row(), SERVER, &facts, FULL)
    };
    assert!(full_ok(&|_| {}).is_ok());
    assert_eq!(
        full_ok(&|f| f.explicit_role = Some("Admin".to_string())),
        Err(Denial::RoleTooLow)
    );
    assert_eq!(
        full_ok(&|f| f.grant_level = Some("read".to_string())),
        Err(Denial::NotGranted)
    );
    assert_eq!(
        full_ok(&|f| f.mode = Some("read".to_string())),
        Err(Denial::ModeTooLow)
    );
    assert_eq!(
        full_ok(&|f| f.full_active = false),
        Err(Denial::FullExpired)
    );
    // a read tool still works on a server whose full period ended: it is back to `read`
    let mut facts = open_facts();
    facts.mode = Some("full".to_string());
    facts.full_active = false;
    assert_eq!(
        decide(&token_row(), SERVER, &facts, FS_READ)
            .unwrap()
            .mode(),
        Mode::Read
    );
    // a tool with no capability does not ask the agent for one
    assert!(full_ok(&|f| f.server_capabilities.clear()).is_ok());
}

#[test]
fn a_level_and_a_mode_are_enums_and_an_unknown_text_is_nothing() {
    assert_eq!(Level::parse("read"), Some(Level::Read));
    assert_eq!(Level::parse("full"), Some(Level::Full));
    for bad in ["", "Read", "write", "*", "admin", "read "] {
        assert_eq!(Level::parse(bad), None, "{bad:?}");
    }
    assert!(Level::Read < Level::Full);
    assert_eq!(
        (Level::Read.as_str(), Level::Full.as_str()),
        ("read", "full")
    );
    assert_eq!(
        (Level::Read.min_role(), Level::Full.min_role()),
        ("Admin", "Owner")
    );
    assert_eq!(Mode::parse(Some("read")), Mode::Read);
    assert_eq!(Mode::parse(Some("full")), Mode::Full);
    for off in [None, Some("off"), Some("Read"), Some("")] {
        assert_eq!(Mode::parse(off), Mode::Off, "{off:?}");
    }
}

/// Decision Q4: level 720 or Total (BR-004's tier for remote control); Free and 360 are not enough; a
/// lookup that failed is a refusal, never a pass.
#[test]
fn the_licence_gate_wants_720_or_total_and_fails_closed() {
    let ok = |level: &str| licence_gate::<()>(Ok(Some(level.to_string())));
    assert_eq!(ok("720"), Ok(()));
    assert_eq!(ok("Total"), Ok(()));
    for level in ["360", "Level720", "total", "720 ", "", "Free"] {
        assert_eq!(ok(level), Err(Denial::LicenceInsufficient), "{level:?}");
    }
    assert_eq!(
        licence_gate::<()>(Ok(None)),
        Err(Denial::LicenceInsufficient)
    );
    assert_eq!(licence_gate::<()>(Err(())), Err(Denial::LicenceUnavailable));
}

/// The stable table of refusals: code, reason word, status. A change is a change of the contract.
#[test]
fn the_refusals_are_a_stable_table_of_codes_words_and_statuses() {
    use axum::http::StatusCode as S;
    let retry = crate::mcp::limits::Retry { after_secs: 7 };
    let table: [(Denial, u64, &str, S); 20] = [
        (Denial::Disabled, 0x0010000F, "mcp_disabled", S::NOT_FOUND),
        (
            Denial::InvalidToken,
            0x00100001,
            "invalid_token",
            S::UNAUTHORIZED,
        ),
        (
            Denial::TokenExpired,
            0x00100002,
            "token_expired",
            S::UNAUTHORIZED,
        ),
        (
            Denial::TokenRevoked,
            0x00100003,
            "token_revoked",
            S::UNAUTHORIZED,
        ),
        (
            Denial::UserInactive,
            0x00100004,
            "user_inactive",
            S::FORBIDDEN,
        ),
        (Denial::NotAMember, 0x00100005, "not_a_member", S::FORBIDDEN),
        (Denial::RoleTooLow, 0x00100006, "role_too_low", S::FORBIDDEN),
        (
            Denial::ServerNotFound,
            0x00100007,
            "server_not_found",
            S::NOT_FOUND,
        ),
        (Denial::NotGranted, 0x00100008, "not_granted", S::FORBIDDEN),
        (
            Denial::ApprovalRequired,
            0x00100009,
            "approval_required",
            S::FORBIDDEN,
        ),
        (Denial::ModeOff, 0x0010000A, "mode_off", S::FORBIDDEN),
        (Denial::ModeTooLow, 0x0010000B, "mode_too_low", S::FORBIDDEN),
        (
            Denial::FullExpired,
            0x0010000C,
            "full_expired",
            S::FORBIDDEN,
        ),
        (
            Denial::ServerPaused,
            0x0010000D,
            "server_paused",
            S::FORBIDDEN,
        ),
        (
            Denial::IdentityMissing,
            0x0010000E,
            "identity_missing",
            S::FORBIDDEN,
        ),
        (
            Denial::AgentIncapable,
            0x00100010,
            "agent_incapable",
            S::CONFLICT,
        ),
        (
            Denial::LicenceInsufficient,
            0x00100011,
            "licence_insufficient",
            S::FORBIDDEN,
        ),
        (
            Denial::LicenceUnavailable,
            0x00100012,
            "licence_unavailable",
            S::SERVICE_UNAVAILABLE,
        ),
        (
            Denial::RateLimited(retry),
            0x00100013,
            "rate_limited",
            S::TOO_MANY_REQUESTS,
        ),
        (
            Denial::Unavailable,
            0x00100014,
            "unavailable",
            S::SERVICE_UNAVAILABLE,
        ),
    ];
    let mut codes_seen = std::collections::BTreeSet::new();
    let mut words_seen = std::collections::BTreeSet::new();
    for (denial, code, word, status) in table {
        assert_eq!(denial.code(), code, "{denial:?}");
        assert_eq!(denial.reason(), word, "{denial:?}");
        assert_eq!(denial.status(), status, "{denial:?}");
        assert!(
            codes_seen.insert(code) && words_seen.insert(word),
            "{denial:?} repeats"
        );
        assert_eq!(code >> 16, 0x0010, "the MCP family");
        let api = denial.into_api_error();
        assert_eq!((api.status, api.code), (status, code));
        assert_eq!(api.message, denial.text());
        assert!(!api.message.is_empty() && !api.message.contains(['{', '}', '/']));
        assert_eq!(
            api.retry_after,
            matches!(denial, Denial::RateLimited(_)).then_some(7)
        );
    }
    // the code that is not a refusal of a call (0x00100016, the 501 of the retired stub, is not a code any more)
    assert_eq!(codes::ERR_MCP_AUDIT_UNAVAILABLE, 0x00100015);
    // the answers that must not tell a caller more than "no such server"
    assert_eq!(Denial::ServerNotFound.text(), "server not found");
}

// ---------------------------------------------------------------------------
// database tier: the acceptance criteria, on the real entry point
// ---------------------------------------------------------------------------

const IP: &str = "198.51.100.4";

async fn call(world: &World, token: &GeneratedToken) -> Result<Granted, Denial> {
    call_on(world, token, world.server).await
}

/// A call that needs the `full` level (reserved: no tool of wave A does).
async fn on_full(world: &World, token: &GeneratedToken) -> Result<Granted, Denial> {
    authz::authorize_call(
        &world.app.state,
        Some(token.expose()),
        world.server,
        FULL,
        None,
    )
    .await
}

async fn call_on(world: &World, token: &GeneratedToken, server: Uuid) -> Result<Granted, Denial> {
    authz::authorize_call(
        &world.app.state,
        Some(token.expose()),
        server,
        FS_READ,
        Some(IP),
    )
    .await
}

/// `granted`, then `change`, then the refusal `expected` at the NEXT call, then `undo` and granted
/// again. The shape of every acceptance test below.
async fn flips(world: &World, token: &GeneratedToken, change: &str, expected: Denial, undo: &str) {
    assert!(
        call(world, token).await.is_ok(),
        "the call is granted before the change"
    );
    world.exec(change).await;
    assert_eq!(call(world, token).await, Err(expected), "{change}");
    assert_eq!(
        call(world, token).await,
        Err(expected),
        "it stays refused: {change}"
    );
    world.exec(undo).await;
    assert!(
        call(world, token).await.is_ok(),
        "granted again after: {undo} (so the change was the cause)"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_token_with_every_layer_open_is_granted_and_carries_what_the_endpoint_needs() {
    let world = World::create().await;
    let (token, id) = world.mint(&world.owner, &[world.server]).await;
    let granted = call(&world, &token).await.expect("granted");
    assert_eq!(granted.token_id(), id);
    assert_eq!(granted.token_name(), "ci bot");
    assert_eq!(granted.cluster_id(), world.cluster);
    assert_eq!(granted.minting_user(), world.owner.id);
    assert_eq!(granted.server_id(), world.server);
    assert_eq!((granted.grant(), granted.mode()), (Level::Read, Mode::Read));
    assert_eq!(granted.roots_json(), Some("[\"/var/log\"]"));
    // an Admin member's token is granted too; a Viewer's is not (the role of a read call is Admin)
    let (admin_token, _) = world.mint(&world.admin, &[world.server]).await;
    assert!(call(&world, &admin_token).await.is_ok());
    let (viewer_token, _) = world.mint(&world.viewer, &[world.server]).await;
    assert_eq!(call(&world, &viewer_token).await, Err(Denial::RoleTooLow));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_expired_token_is_refused_at_the_next_call() {
    let world = World::create().await;
    let (token, id) = world.mint(&world.owner, &[world.server]).await;
    flips(
        &world,
        &token,
        &format!(
            "UPDATE mcp_tokens SET expires_at = now() - interval '1 second' WHERE id = '{id}'"
        ),
        Denial::TokenExpired,
        &format!("UPDATE mcp_tokens SET expires_at = now() + interval '1 hour' WHERE id = '{id}'"),
    )
    .await;
    assert_eq!(Denial::TokenExpired.code(), codes::ERR_MCP_TOKEN_EXPIRED);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_revoked_token_is_refused_at_the_next_call_and_revoke_all_takes_every_token() {
    let world = World::create().await;
    let (token, id) = world.mint(&world.owner, &[world.server]).await;
    let (other, _) = world.mint(&world.admin, &[world.server]).await;
    assert!(call(&world, &token).await.is_ok());
    let (cluster, actor) = (world.cluster, world.owner.id);
    let revoke = |cluster: Uuid, reason: &'static str| {
        let store = world.store();
        async move {
            store
                .revoke_token(cluster, id, actor, reason, &|_: &TokenBrief| {
                    World::admin_row(cluster, actor, "McpTokenRevoke", Some(id))
                })
                .await
                .unwrap()
        }
    };
    assert_eq!(revoke(cluster, "test").await, RevokeOutcome::Revoked);
    assert_eq!(call(&world, &token).await, Err(Denial::TokenRevoked));
    assert_eq!(call(&world, &token).await, Err(Denial::TokenRevoked));
    // revoking again changes nothing, and a revoke through ANOTHER cluster's path changes nothing
    assert_eq!(
        revoke(cluster, "again").await,
        RevokeOutcome::AlreadyRevoked
    );
    assert_eq!(
        revoke(world.other_cluster, "wrong cluster").await,
        RevokeOutcome::NotFound
    );
    // the other token is untouched until revoke-all
    assert!(call(&world, &other).await.is_ok());
    assert_eq!(
        world
            .store()
            .revoke_all_tokens(cluster, actor, "revoke-all", &|ids: &[Uuid]| {
                let _ = ids;
                World::admin_row(cluster, actor, "McpRevokeAll", Some(cluster))
            })
            .await
            .unwrap()
            .len(),
        1,
        "one live token was left"
    );
    assert_eq!(call(&world, &other).await, Err(Denial::TokenRevoked));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_minting_user_who_is_blocked_paused_or_deleted_stops_the_token_at_the_next_call() {
    let world = World::create().await;
    let (token, _) = world.mint(&world.admin, &[world.server]).await;
    let user = world.admin.id;
    flips(
        &world,
        &token,
        &format!("UPDATE app_users SET blocked_at = now() WHERE id = '{user}'"),
        Denial::UserInactive,
        &format!("UPDATE app_users SET blocked_at = NULL WHERE id = '{user}'"),
    )
    .await;
    flips(
        &world,
        &token,
        &format!("UPDATE app_users SET platform_paused = TRUE WHERE id = '{user}'"),
        Denial::UserInactive,
        &format!("UPDATE app_users SET platform_paused = FALSE WHERE id = '{user}'"),
    )
    .await;
    flips(
        &world,
        &token,
        &format!("UPDATE app_users SET deleted_at = now() WHERE id = '{user}'"),
        Denial::UserInactive,
        &format!("UPDATE app_users SET deleted_at = NULL WHERE id = '{user}'"),
    )
    .await;
}

/// A member who is REMOVED loses the tokens he minted in the statement that removes him (the trigger),
/// and a member who is added back, with the same role, does not get them back.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_member_who_is_removed_and_added_back_does_not_revive_an_old_token() {
    let world = World::create().await;
    let (token, id) = world.mint(&world.admin, &[world.server]).await;
    assert!(call(&world, &token).await.is_ok());
    world
        .exec(&format!(
            "DELETE FROM cluster_members WHERE cluster_id = '{}' AND user_id = '{}'",
            world.cluster, world.admin.id
        ))
        .await;
    assert_eq!(
        call(&world, &token).await,
        Err(Denial::TokenRevoked),
        "removed"
    );
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT revoked_reason FROM mcp_tokens WHERE id = '{id}'"
            ))
            .await,
        "member_removed"
    );
    // added back with the very same role: the old token stays dead
    world
        .exec(&format!(
            "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{}', '{}', 'Admin')",
            world.cluster, world.admin.id
        ))
        .await;
    assert_eq!(
        call(&world, &token).await,
        Err(Denial::TokenRevoked),
        "added back: the old token must not come back"
    );
    // a token minted after the member was added back works: the user is fine, the OLD token was the problem
    let (fresh, _) = world.mint(&world.admin, &[world.server]).await;
    assert!(call(&world, &fresh).await.is_ok());
}

/// The trigger is the first line of defence; the live check of the role is the second. With the trigger
/// switched off a removed member's token is refused because he has no role, and a demoted one because
/// his role is too low.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn without_the_trigger_the_live_role_check_still_refuses_a_removed_or_demoted_member() {
    let world = World::create().await;
    world
        .exec("ALTER TABLE cluster_members DISABLE TRIGGER trg_mcp_member_changed")
        .await;
    let (token, id) = world.mint(&world.admin, &[world.server]).await;
    let member = format!(
        "cluster_id = '{}' AND user_id = '{}'",
        world.cluster, world.admin.id
    );
    // demoted
    world
        .exec(&format!(
            "UPDATE cluster_members SET role = 'Viewer' WHERE {member}"
        ))
        .await;
    assert_eq!(call(&world, &token).await, Err(Denial::RoleTooLow));
    world
        .exec(&format!(
            "UPDATE cluster_members SET role = 'Admin' WHERE {member}"
        ))
        .await;
    assert!(
        call(&world, &token).await.is_ok(),
        "restored: granted again"
    );
    // removed
    world
        .exec(&format!("DELETE FROM cluster_members WHERE {member}"))
        .await;
    assert_eq!(call(&world, &token).await, Err(Denial::NotAMember));
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT (revoked_at IS NULL)::text FROM mcp_tokens WHERE id = '{id}'"
            ))
            .await,
        "true",
        "the trigger was off: the token is not revoked, the live check refused it"
    );
}

/// A DEMOTED member (his role changed) loses his tokens in the same statement; a role "changed" to the
/// same value does not.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_demoted_member_loses_the_tokens_he_minted_and_an_unchanged_role_does_not() {
    let world = World::create().await;
    let (token, id) = world.mint(&world.admin, &[world.server]).await;
    let member = format!(
        "cluster_id = '{}' AND user_id = '{}'",
        world.cluster, world.admin.id
    );
    world
        .exec(&format!(
            "UPDATE cluster_members SET role = 'Admin' WHERE {member}"
        ))
        .await;
    assert!(
        call(&world, &token).await.is_ok(),
        "the same role: the token stays"
    );
    world
        .exec(&format!(
            "UPDATE cluster_members SET role = 'Viewer' WHERE {member}"
        ))
        .await;
    assert_eq!(call(&world, &token).await, Err(Denial::TokenRevoked));
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT revoked_reason FROM mcp_tokens WHERE id = '{id}'"
            ))
            .await,
        "member_role_changed"
    );
    // promoted again: the old token stays revoked
    world
        .exec(&format!(
            "UPDATE cluster_members SET role = 'Admin' WHERE {member}"
        ))
        .await;
    assert_eq!(call(&world, &token).await, Err(Denial::TokenRevoked));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_moved_to_another_cluster_stops_the_token_at_the_next_call() {
    let world = World::create().await;
    let (token, id) = world.mint(&world.owner, &[world.server]).await;
    flips(
        &world,
        &token,
        &format!(
            "UPDATE servers SET cluster_id = '{}' WHERE id = '{}'",
            world.other_cluster, world.server
        ),
        Denial::ServerNotFound,
        // moving it back is not enough since QA-A3-16: the move reset the mode and dropped the grants (the
        // previous owner's choices are inherited by nobody, not even by him), so the owner switches it on
        // and grants it again
        &format!(
            "UPDATE servers SET cluster_id = '{cluster}' WHERE id = '{server}'; \
             UPDATE server_mcp_settings SET mode = 'read' WHERE server_id = '{server}'; \
             INSERT INTO mcp_token_grants (token_id, server_id, level) VALUES ('{id}', '{server}', 'read')",
            cluster = world.cluster,
            server = world.server,
        ),
    )
    .await;
}

/// Tenant isolation: the token of cluster A against a server of cluster B answers exactly as an unknown
/// server does (status, code and text), so the answer is no oracle for the existence of a server.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_of_another_cluster_answers_like_an_unknown_server() {
    let world = World::create().await;
    let (token, _) = world.mint(&world.owner, &[world.server]).await;
    let foreign = call_on(&world, &token, world.other_server)
        .await
        .unwrap_err();
    let unknown = call_on(&world, &token, Uuid::new_v4()).await.unwrap_err();
    assert_eq!(foreign, Denial::ServerNotFound);
    assert_eq!(foreign, unknown);
    assert_eq!(
        foreign.into_api_error().message,
        unknown.into_api_error().message
    );
}

/// Decision Q3. A platform admin who is not a member of the cluster, and the holder of a legacy
/// `cluster_access_grants` row, rank as Owner on every other gate. Here they have no role: a token they
/// minted (the rows are inserted by hand: no route lets them) is refused, and neither may create a grant.
/// The explicit owner may; a plain Admin member may not.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_platform_admin_and_a_legacy_grant_holder_have_no_rights_here_only_the_explicit_owner_grants()
 {
    let world = World::create().await;
    for (who, user) in [
        ("platform admin", &world.platform_admin),
        ("grant holder", &world.grant_holder),
    ] {
        let (token, _) = world.mint(user, &[world.server]).await;
        assert_eq!(
            call(&world, &token).await,
            Err(Denial::NotAMember),
            "{who} has no explicit role in the cluster"
        );
        assert!(
            !authz::explicit_owner_may_grant(&world.app.state, world.cluster, user.id)
                .await
                .unwrap(),
            "{who} must not create grants"
        );
    }
    // the same two users DO rank as Owner on the other gates (the premise of the decision)
    assert_eq!(
        world
            .scalar(&format!(
                "SELECT count(*)::text FROM cluster_access_grants WHERE user_id = '{}'",
                world.grant_holder.id
            ))
            .await,
        "1"
    );
    // a plain Admin member may not create a grant; the cluster's owner may
    assert!(
        !authz::explicit_owner_may_grant(&world.app.state, world.cluster, world.admin.id)
            .await
            .unwrap()
    );
    assert!(
        authz::explicit_owner_may_grant(&world.app.state, world.cluster, world.owner.id)
            .await
            .unwrap()
    );
    // the owner of ANOTHER cluster is no owner of this one
    assert!(
        !authz::explicit_owner_may_grant(&world.app.state, world.cluster, world.other_owner.id)
            .await
            .unwrap()
    );
    // an explicit `Owner` member row counts (the table allows the word); a deleted owner hides the cluster
    world
        .exec(&format!(
            "UPDATE cluster_members SET role = 'Owner' WHERE cluster_id = '{}' AND user_id = '{}'",
            world.cluster, world.admin.id
        ))
        .await;
    assert!(
        authz::explicit_owner_may_grant(&world.app.state, world.cluster, world.admin.id)
            .await
            .unwrap()
    );
    world
        .exec(&format!(
            "UPDATE app_users SET deleted_at = now() WHERE id = '{}'",
            world.owner.id
        ))
        .await;
    assert!(
        !authz::explicit_owner_may_grant(&world.app.state, world.cluster, world.admin.id)
            .await
            .unwrap(),
        "the cluster of a deleted owner is hidden from everybody"
    );
}

/// VEZHA-81 carried over: when the OWNER of the cluster is deleted the cluster is hidden from its
/// members, and so from the token of a member (restoring the owner brings the token back).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_cluster_of_a_deleted_owner_is_hidden_from_a_token_of_a_member_too() {
    let world = World::create().await;
    let (token, _) = world.mint(&world.admin, &[world.server]).await;
    flips(
        &world,
        &token,
        &format!(
            "UPDATE app_users SET deleted_at = now() WHERE id = '{}'",
            world.owner.id
        ),
        Denial::NotAMember,
        &format!(
            "UPDATE app_users SET deleted_at = NULL WHERE id = '{}'",
            world.owner.id
        ),
    )
    .await;
}

/// Decision Q5: a server with no identity secret (admitted on its UUID alone) is refused at every call.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_with_no_identity_secret_is_refused_at_every_call() {
    let world = World::create().await;
    let (token, _) = world.mint(&world.owner, &[world.server]).await;
    let secret =
        "decode('00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff', 'hex')";
    flips(
        &world,
        &token,
        &format!(
            "UPDATE servers SET identity_secret = NULL WHERE id = '{}'",
            world.server
        ),
        Denial::IdentityMissing,
        &format!(
            "UPDATE servers SET identity_secret = {secret} WHERE id = '{}'",
            world.server
        ),
    )
    .await;
}

/// Decision Q4: the licence is read at every call; 720 and Total pass, 360 and none do not, an unreadable
/// licence fails closed.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_licence_decides_at_every_call_720_and_total_pass_and_a_lookup_failure_fails_closed() {
    let world = World::create().await;
    let (token, _) = world.mint(&world.owner, &[world.server]).await;
    for (level, allowed) in [
        (Some("Level720"), true),
        (Some("Total"), true),
        (Some("Level360"), false),
        (None, false),
    ] {
        world.licence(world.server, level).await;
        let answer = call(&world, &token).await;
        if allowed {
            assert!(answer.is_ok(), "{level:?}: {answer:?}");
        } else {
            assert_eq!(answer, Err(Denial::LicenceInsufficient), "{level:?}");
        }
    }
    // a licence that ends or is paused takes effect at the next call
    world.licence(world.server, Some("Total")).await;
    flips(
        &world,
        &token,
        "UPDATE licenses SET is_active = FALSE",
        Denial::LicenceInsufficient,
        "UPDATE licenses SET is_active = TRUE",
    )
    .await;
    // the licence tables cannot be read: refused, not passed
    world
        .exec("ALTER TABLE server_license_assignments RENAME TO server_license_assignments_away")
        .await;
    assert_eq!(call(&world, &token).await, Err(Denial::LicenceUnavailable));
    world
        .exec("ALTER TABLE server_license_assignments_away RENAME TO server_license_assignments")
        .await;
    assert!(call(&world, &token).await.is_ok());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_server_mode_the_grant_the_pause_and_the_agent_decide_at_every_call() {
    let world = World::create().await;
    let (token, id) = world.mint(&world.owner, &[world.server]).await;
    let server = world.server;
    flips(
        &world,
        &token,
        &format!("UPDATE server_mcp_settings SET mode = 'off' WHERE server_id = '{server}'"),
        Denial::ModeOff,
        &format!("UPDATE server_mcp_settings SET mode = 'read' WHERE server_id = '{server}'"),
    )
    .await;
    flips(
        &world,
        &token,
        &format!("DELETE FROM server_mcp_settings WHERE server_id = '{server}'"),
        Denial::ModeOff,
        &format!("INSERT INTO server_mcp_settings (server_id, mode) VALUES ('{server}', 'read')"),
    )
    .await;
    flips(
        &world,
        &token,
        &format!("DELETE FROM mcp_token_grants WHERE token_id = '{id}'"),
        Denial::NotGranted,
        &format!("INSERT INTO mcp_token_grants (token_id, server_id, level) VALUES ('{id}', '{server}', 'read')"),
    )
    .await;
    flips(
        &world,
        &token,
        &format!("UPDATE mcp_token_grants SET requires_approval = TRUE WHERE token_id = '{id}'"),
        Denial::ApprovalRequired,
        &format!("UPDATE mcp_token_grants SET requires_approval = FALSE WHERE token_id = '{id}'"),
    )
    .await;
    flips(
        &world,
        &token,
        &format!("UPDATE servers SET platform_paused = TRUE WHERE id = '{server}'"),
        Denial::ServerPaused,
        &format!("UPDATE servers SET platform_paused = FALSE WHERE id = '{server}'"),
    )
    .await;
    flips(
        &world,
        &token,
        &format!("UPDATE servers SET agent_capabilities = '{{}}' WHERE id = '{server}'"),
        Denial::AgentIncapable,
        &format!(
            "UPDATE servers SET agent_capabilities = ARRAY['mcp_fs_v1'] WHERE id = '{server}'"
        ),
    )
    .await;
}

/// `full` is reserved in wave A (no tool needs it), but the rule exists and is tested: it needs an Owner,
/// a `full` grant, mode `full` and a time box that has not ended; a read grant and mode `read` do not
/// reach it. The server's `full_until` is read with the database's clock.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_full_level_is_checked_against_grant_mode_and_the_time_box() {
    let world = World::create().await;
    let (token, id) = world.mint(&world.owner, &[world.server]).await;
    assert_eq!(
        on_full(&world, &token).await,
        Err(Denial::NotGranted),
        "a read grant does not reach full"
    );
    world
        .exec(&format!(
            "UPDATE mcp_token_grants SET level = 'full' WHERE token_id = '{id}'"
        ))
        .await;
    assert_eq!(
        on_full(&world, &token).await,
        Err(Denial::ModeTooLow),
        "mode read does not reach full"
    );
    world
        .exec(&format!(
            "UPDATE server_mcp_settings SET mode = 'full', full_until = now() + interval '1 hour' WHERE server_id = '{}'",
            world.server
        ))
        .await;
    assert!(on_full(&world, &token).await.is_ok());
    world
        .exec(&format!(
            "UPDATE server_mcp_settings SET full_until = now() - interval '1 second' WHERE server_id = '{}'",
            world.server
        ))
        .await;
    assert_eq!(on_full(&world, &token).await, Err(Denial::FullExpired));
    // the admin member's token cannot use full even with every other fact right
    let (admin_token, admin_id) = world.mint(&world.admin, &[world.server]).await;
    world
        .exec(&format!(
            "UPDATE mcp_token_grants SET level = 'full' WHERE token_id = '{admin_id}'; \
             UPDATE server_mcp_settings SET full_until = now() + interval '1 hour' WHERE server_id = '{}'",
            world.server
        ))
        .await;
    assert_eq!(on_full(&world, &admin_token).await, Err(Denial::RoleTooLow));
}

/// The entry point's own rules: MCP off is a refusal before anything is read; a text that is not a
/// token and an unknown token are one answer; a token of the right shape is looked up by hash.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_entry_point_refuses_when_mcp_is_off_and_answers_one_way_for_a_bad_credential() {
    let off = World::create_with(&[]).await;
    let (token, _) = off.mint(&off.owner, &[off.server]).await;
    assert_eq!(
        call(&off, &token).await,
        Err(Denial::Disabled),
        "MCP_ENABLED unset"
    );
    assert!(
        !off.app.state.mcp.enabled(),
        "the harness default is off, like production"
    );

    let world = World::create().await;
    let unknown = token::generate().unwrap();
    let a = authz::authorize_call(
        &world.app.state,
        Some(unknown.expose()),
        world.server,
        FS_READ,
        None,
    )
    .await;
    let b = authz::authorize_call(
        &world.app.state,
        Some("vzm_short"),
        world.server,
        FS_READ,
        None,
    )
    .await;
    let c = authz::authorize_call(
        &world.app.state,
        Some("Bearer vzm_x"),
        world.server,
        FS_READ,
        None,
    )
    .await;
    let d = authz::authorize_call(&world.app.state, None, world.server, FS_READ, None).await;
    for answer in [a, b, c, d] {
        assert_eq!(answer, Err(Denial::InvalidToken));
    }
    // the right token with one character changed is no token
    let (live, _) = world.mint(&world.owner, &[world.server]).await;
    let mut changed = live.expose().to_string();
    let last = changed.pop().unwrap();
    changed.push(if last == 'A' { 'B' } else { 'A' });
    assert_eq!(
        authz::authorize_call(
            &world.app.state,
            Some(&changed),
            world.server,
            FS_READ,
            None
        )
        .await,
        Err(Denial::InvalidToken)
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_use_of_a_token_is_recorded_once_a_minute_and_again_when_the_address_changes() {
    let world = World::create().await;
    let (token, id) = world.mint(&world.owner, &[world.server]).await;
    let used = || {
        let client = &world.client;
        async move {
            let row = client
                .query_one(
                    "SELECT last_used_at::text AS at, last_used_ip FROM mcp_tokens WHERE id = $1",
                    &[&id],
                )
                .await
                .unwrap();
            (
                row.get::<_, Option<String>>("at"),
                row.get::<_, Option<String>>("last_used_ip"),
            )
        }
    };
    assert_eq!(used().await, (None, None));
    call(&world, &token).await.unwrap();
    let (first_at, first_ip) = used().await;
    assert!(first_at.is_some());
    assert_eq!(first_ip.as_deref(), Some(IP));
    // the same address within the minute: not written again
    call(&world, &token).await.unwrap();
    assert_eq!(used().await.0, first_at);
    // another address: written at once
    authz::authorize_call(
        &world.app.state,
        Some(token.expose()),
        world.server,
        FS_READ,
        Some("203.0.113.77"),
    )
    .await
    .unwrap();
    let (_, second_ip) = used().await;
    assert_eq!(second_ip.as_deref(), Some("203.0.113.77"));
    // a refused token is not recorded as used
    world
        .exec(&format!("UPDATE mcp_tokens SET revoked_at = now(), last_used_at = NULL, last_used_ip = NULL WHERE id = '{id}'"))
        .await;
    assert_eq!(call(&world, &token).await, Err(Denial::TokenRevoked));
    assert_eq!(used().await, (None, None));
}

/// The per-token limit stops a token before the database is asked for its facts, and one token's flood
/// does not touch another's; the global brake slows credentials that are not tokens.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_limits_stop_a_flooding_token_and_brake_credentials_that_are_not_tokens() {
    let world = World::create_with(&[
        ("MCP_ENABLED", "1"),
        ("MCP_CALLS_PER_MIN", "3"),
        ("MCP_INVALID_TOKENS_PER_MIN", "3"),
        ("MCP_BRAKED_LOOKUPS_PER_SEC", "1"),
    ])
    .await;
    let (flood, _) = world.mint(&world.owner, &[world.server]).await;
    let (calm, _) = world.mint(&world.admin, &[world.server]).await;
    for _ in 0..3 {
        assert!(call(&world, &flood).await.is_ok());
    }
    let refused = call(&world, &flood).await.unwrap_err();
    assert!(
        matches!(refused, Denial::RateLimited(retry) if retry.after_secs >= 1),
        "{refused:?}"
    );
    assert_eq!(refused.code(), codes::ERR_MCP_RATE_LIMITED);
    assert_eq!(
        refused.into_api_error().status,
        axum::http::StatusCode::TOO_MANY_REQUESTS
    );
    assert!(
        call(&world, &calm).await.is_ok(),
        "another token has its own budget"
    );

    // credentials that are not tokens: after 3 in a minute the process brakes (1 lookup a second)
    let mut answers = Vec::new();
    for _ in 0..12 {
        let unknown = token::generate().unwrap();
        answers.push(
            authz::authorize_call(
                &world.app.state,
                Some(unknown.expose()),
                world.server,
                FS_READ,
                None,
            )
            .await
            .unwrap_err(),
        );
    }
    assert!(
        answers.iter().any(|a| matches!(a, Denial::RateLimited(_))),
        "{answers:?}"
    );
    assert!(
        answers.iter().take(3).all(|a| *a == Denial::InvalidToken),
        "{answers:?}"
    );
}

/// The audit row of a denied call and of a granted one share the pipeline; the coalescer of the runtime
/// belongs to the state of THIS app, so two apps do not share it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_limiters_belong_to_the_state_of_one_app_not_to_the_process() {
    let a = World::create().await;
    let b = World::create().await;
    let token = Uuid::from_u128(9);
    let now = std::time::Instant::now();
    assert_eq!(a.app.state.mcp.denials.on_denied(token, now), Some(0));
    assert_eq!(a.app.state.mcp.denials.on_denied(token, now), None);
    assert_eq!(
        b.app.state.mcp.denials.on_denied(token, now),
        Some(0),
        "another app, another coalescer"
    );
}
