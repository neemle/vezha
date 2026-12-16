//! VEZHA-29 S-RAW-7: the differential of the agent runtime (`grpc_modes/{agent_stream, policy, runtime_state}.rs`, `ip_stick.rs`,
//! `ca.rs`), recorded on the tree BEFORE its statements moved behind the `AgentRuntime` port and committed as
//! `sraw7_agent_xdiff_matrix.txt`. The tree that moves the statements runs the SAME file against that transcript, so a line that
//! changes is a line the move owns (TESTING.md `## VEZHA-29 S-RAW-7` lists every one). It uses only the real ingress and
//! enrolment servers of the ingress tests, the helpers of this module's parent and a probe connection with SQL of the test's own.
//!
//! Per situation (a FRESH world: the seeded servers, owners, licences and geo rules of the ingress tests, then ONE turn of what the
//! statements read, then the DATABASE STATE after the setup) it says:
//!
//! * a HELLO for each kind of identity and server: legacy (no proof), a valid proof, a wrong proof, an expired proof, a replayed
//!   proof, an unknown server; a paused server, an ignored one, a blocked / deleted / platform-paused owner, an address that is not
//!   the pinned one (`Reject`, `Ignore`, `Allow` policies), geo-ruled owners behind a hand-built GeoIP database: the `Welcome` (or
//!   the status), whether the hub registered the agent, what the hello wrote to the row (`agent_version`, `arch`, `last_ip`,
//!   `has_gui`, `last_seen_at`) and the PIN that stands afterwards;
//! * the ENROLMENT calls that take and give back a bootstrap token and use the CA: a join, a mint, a second mint of the same token,
//!   a mint of a token aged past its lifetime, garbage tokens, a reconnect and its mint; with the rows the tables hold afterwards
//!   (bootstrap tokens, CA credentials, the identity secret of the server).
//!
//! The situations: the fixture; geo rules; every table or column a statement reads turned over (geo tables, licence tables, the
//! owner's mismatch policy, the collectors column, the bootstrap tokens, the CA credentials); a CA row that is not a PEM; a trigger
//! that refuses the hello's write and one that refuses the pin.
//!
//! `QA_SRAW7_OUT_AGENT=<file>` names the transcript to write instead of comparing.

use super::*;

const MATRIX_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/grpc_ingress_tests/sraw7_agent_xdiff_matrix.txt"
);

struct Situation {
    label: &'static str,
    geo: bool,
    /// Whether the enrolment calls run too (the situation that turns the owner's account row over breaks the HTTP route that mints the codes).
    enrol: bool,
    set: &'static str,
}

const SITUATIONS: &[Situation] = &[
    Situation {
        label: "fixture",
        geo: false,
        enrol: true,
        set: "",
    },
    Situation {
        label: "geo-rules",
        geo: true,
        enrol: true,
        set: "",
    },
    Situation {
        label: "geo-blocks-table-missing",
        geo: true,
        enrol: true,
        set: "ALTER TABLE geo_blocks RENAME TO geo_blocks_x",
    },
    Situation {
        label: "global-geo-blocks-table-missing",
        geo: true,
        enrol: true,
        set: "ALTER TABLE global_geo_blocks RENAME TO global_geo_blocks_x",
    },
    Situation {
        label: "licenses-table-missing",
        geo: false,
        enrol: true,
        set: "ALTER TABLE licenses RENAME TO licenses_x",
    },
    Situation {
        label: "assignments-table-missing",
        geo: false,
        enrol: true,
        set: "ALTER TABLE server_license_assignments RENAME TO server_license_assignments_x",
    },
    Situation {
        label: "ip-mismatch-policy-column-missing",
        geo: false,
        enrol: false,
        set: "ALTER TABLE app_users RENAME COLUMN ip_mismatch_policy TO ip_mismatch_policy_x",
    },
    Situation {
        label: "collectors-column-missing",
        geo: false,
        enrol: true,
        set: "ALTER TABLE clusters RENAME COLUMN enabled_collectors_json TO enabled_collectors_json_x",
    },
    Situation {
        label: "hello-write-refused-by-a-trigger",
        geo: false,
        enrol: true,
        set: concat!(
            "CREATE FUNCTION sraw7_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'sraw7 refuses'; END $$; ",
            "CREATE TRIGGER sraw7_refuse_hello BEFORE UPDATE OF agent_version, arch, last_ip, has_gui ON servers FOR EACH ROW WHEN (NEW.has_gui IS NOT NULL) EXECUTE FUNCTION sraw7_refuse()"
        ),
    },
    Situation {
        label: "pin-refused-by-a-trigger",
        geo: false,
        enrol: true,
        set: concat!(
            "CREATE FUNCTION sraw7_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'sraw7 refuses'; END $$; ",
            "CREATE TRIGGER sraw7_refuse_pin BEFORE UPDATE OF pinned_ip ON servers FOR EACH ROW WHEN (NOT (NEW.has_gui IS NULL AND NEW.agent_version IS NULL AND NEW.last_ip IS NULL)) EXECUTE FUNCTION sraw7_refuse()"
        ),
    },
    Situation {
        label: "bootstrap-tokens-table-missing",
        geo: false,
        enrol: true,
        set: "ALTER TABLE bootstrap_tokens RENAME TO bootstrap_tokens_x",
    },
    Situation {
        label: "ca-credentials-table-missing",
        geo: false,
        enrol: true,
        set: "ALTER TABLE ca_credentials RENAME TO ca_credentials_x",
    },
    Situation {
        label: "ca-credentials-not-a-pem",
        geo: false,
        enrol: true,
        set: "INSERT INTO ca_credentials (id, cert_pem, key_pem) VALUES (1, 'not a certificate', 'not a key')",
    },
    Situation {
        label: "revoked-agent-certs-table-missing",
        geo: false,
        enrol: true,
        set: "ALTER TABLE revoked_agent_certs RENAME TO revoked_agent_certs_x",
    },
];

/// A hello row of the ingress tests, plus the PIN that stands afterwards (also for a refused hello: a refusal pins nothing).
async fn row(
    world: &World,
    ingress: &Ingress,
    label: &str,
    server: &str,
    hello: grpc::Hello,
    metadata: &[(&str, &str)],
) -> String {
    let mut text = hello_row(world, ingress, label, server, hello, metadata).await;
    let pin = match world
        .db
        .query_opt(
            "SELECT COALESCE(pinned_ip, '<null>'), ip_stick_mode FROM servers WHERE id = $1",
            &[&world.id(server)],
        )
        .await
    {
        Ok(Some(row)) => format!(
            "{:?} stick={}",
            row.get::<_, String>(0),
            row.get::<_, bool>(1)
        ),
        Ok(None) => "no row".to_string(),
        Err(_) => "unreadable".to_string(),
    };
    text.push_str(&format!("\n  pin: {pin}"));
    text
}

async fn hello_lines(world: &World, ingress: &Ingress) -> String {
    let now = datetime::unix_now();
    let mut out = String::new();
    let mut add = |text: String| {
        out.push_str(&text);
        out.push('\n');
    };
    add(row(
        world,
        ingress,
        "legacy hello",
        "s_total",
        hello_for(world, "s_total"),
        &[],
    )
    .await);
    let mut hello = hello_for(world, "s_total");
    hello.agent_version = "9.9.9".to_string();
    hello.arch = "aarch64".to_string();
    hello.has_gui = true;
    hello.agent_public_ip = "198.51.100.77".to_string();
    add(row(
        world,
        ingress,
        "legacy hello with version, arch, gui and a public address",
        "s_total",
        hello,
        &[],
    )
    .await);
    let mut hello = hello_for(world, "s_total");
    hello.agent_version = String::new();
    hello.arch = String::new();
    add(row(
        world,
        ingress,
        "legacy hello with no version and no arch (arch keeps its value)",
        "s_total",
        hello,
        &[],
    )
    .await);
    add(row(
        world,
        ingress,
        "valid proof",
        "s_secret",
        signed_hello(world, "s_secret", SECRET_HEX, &nonce_of(701), now),
        &[],
    )
    .await);
    add(row(
        world,
        ingress,
        "wrong proof",
        "s_secret",
        wrong_proof_of(world, &nonce_of(702), now),
        &[],
    )
    .await);
    add(row(
        world,
        ingress,
        "expired proof",
        "s_secret",
        signed_hello(world, "s_secret", SECRET_HEX, &nonce_of(703), now - 3600),
        &[],
    )
    .await);
    add(row(
        world,
        ingress,
        "valid proof again (a second nonce)",
        "s_secret",
        signed_hello(world, "s_secret", SECRET_HEX, &nonce_of(704), now),
        &[],
    )
    .await);
    add(row(
        world,
        ingress,
        "the same proof replayed",
        "s_secret",
        signed_hello(world, "s_secret", SECRET_HEX, &nonce_of(704), now),
        &[],
    )
    .await);
    add(row(
        world,
        ingress,
        "no proof for a server with a secret",
        "s_secret",
        hello_for(world, "s_secret"),
        &[],
    )
    .await);
    let mut hello = hello_for(world, "s_total");
    hello.server_id = Uuid::new_v4().to_string();
    add(row(world, ingress, "unknown server", "s_total", hello, &[]).await);
    for (label, server) in [
        ("platform-paused server", "s_paused"),
        ("server stored as Ignore", "s_ignore"),
        ("server without a licence", "s_paused_nolic"),
        ("licence 360", "s_360"),
        (
            "expired licences, the newer one expired too",
            "s_two_expired_newer",
        ),
        ("owner blocked", "s_blocked_owner"),
        ("owner deleted", "s_deleted_owner"),
        ("owner platform-paused", "s_owner_paused"),
    ] {
        add(row(world, ingress, label, server, hello_for(world, server), &[]).await);
    }
    // addresses: the peer is the loopback, a trusted proxy; the effective address is the forwarded one
    for (label, server, xff) in [
        (
            "pinned server, the pinned address",
            "s_pinned",
            "203.0.113.50",
        ),
        (
            "pinned server, another address (Allow)",
            "s_pinned",
            "198.51.100.9",
        ),
        (
            "pinned server of an owner who rejects, another address",
            "s_pinned_reject",
            "198.51.100.9",
        ),
        (
            "pinned server of an owner who ignores, another address",
            "s_pinned_ignore",
            "198.51.100.9",
        ),
        (
            "unpinned server, the first address",
            "s_total",
            "198.51.100.10",
        ),
    ] {
        add(row(
            world,
            ingress,
            label,
            server,
            hello_for(world, server),
            &[("x-forwarded-for", xff)],
        )
        .await);
    }
    // the stick mode off: the address is kept, a different one is a mismatch, an empty pin takes the first address
    world
        .exec("UPDATE servers SET ip_stick_mode = FALSE WHERE name IN ('s_pinned', 's_pinned_reject', 's_pinned_ignore', 's_total')")
        .await;
    for (label, server, xff) in [
        (
            "stick off, pinned, the same address",
            "s_pinned",
            "203.0.113.50",
        ),
        (
            "stick off, pinned, another address (Allow)",
            "s_pinned",
            "198.51.100.9",
        ),
        (
            "stick off, pinned, another address (Reject)",
            "s_pinned_reject",
            "198.51.100.9",
        ),
        (
            "stick off, pinned, another address (Ignore)",
            "s_pinned_ignore",
            "198.51.100.9",
        ),
    ] {
        add(row(
            world,
            ingress,
            label,
            server,
            hello_for(world, server),
            &[("x-forwarded-for", xff)],
        )
        .await);
    }
    // an unpinned server with the stick mode off pins the first address (reset_server_row empties the pin)
    add(row(
        world,
        ingress,
        "stick off, no pin yet, the first address",
        "s_total",
        hello_for(world, "s_total"),
        &[("x-forwarded-for", "198.51.100.10")],
    )
    .await);
    // geo-ruled owners (rules exist in the geo situations: the hand-built database answers for the forwarded address)
    for (label, server, xff) in [
        (
            "geo owner, an address the rules allow",
            "s_geo",
            "203.0.113.9",
        ),
        ("geo owner, a blocked country", "s_geo", "198.51.100.9"),
        (
            "geo owner, no address the database knows",
            "s_geo",
            "10.9.9.9",
        ),
        (
            "second geo owner, a blocked continent",
            "s_geo2",
            "100.64.0.9",
        ),
        ("globally blocked country", "s_total", "100.64.0.9"),
        (
            "globally blocked (business type, not enforced) country",
            "s_total",
            "100.65.0.9",
        ),
    ] {
        add(row(
            world,
            ingress,
            label,
            server,
            hello_for(world, server),
            &[("x-forwarded-for", xff)],
        )
        .await);
    }
    out
}

async fn state_text(world: &World, sql: &str) -> String {
    match world.db.query(sql, &[]).await {
        Ok(rows) => rows
            .iter()
            .map(|r| {
                (0..r.len())
                    .map(|i| {
                        r.try_get::<_, i64>(i)
                            .map(|n| n.to_string())
                            .or_else(|_| r.try_get::<_, bool>(i).map(|b| b.to_string()))
                            .or_else(|_| r.try_get::<_, String>(i))
                            .unwrap_or_else(|_| "?".to_string())
                    })
                    .collect::<Vec<_>>()
                    .join("/")
            })
            .collect::<Vec<_>>()
            .join(","),
        Err(_) => "n/a".to_string(),
    }
}

async fn enrolment_state(world: &World, label: &str) -> String {
    format!(
        "   state after {label}: servers={} bootstrap_tokens(total/live)={} ca={} certs_revoked={}",
        state_text(world, "SELECT count(*)::bigint FROM servers").await,
        state_text(
            world,
            "SELECT count(*)::bigint, count(*) FILTER (WHERE expires_at > now())::bigint FROM bootstrap_tokens"
        )
        .await,
        state_text(world, "SELECT count(*)::bigint FROM ca_credentials").await,
        state_text(world, "SELECT count(*)::bigint FROM revoked_agent_certs").await,
    )
}

fn token_text(token: &str) -> String {
    if token.is_empty() {
        "no token".to_string()
    } else {
        format!("a token of {} bytes", token.len())
    }
}

async fn enrolment_lines(world: &World) -> String {
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let mut out = String::new();
    out.push_str(&enrolment_state(world, "the setup").await);
    out.push('\n');

    // a join, a mint, a second mint of the same token
    let otp = world.http_join_otp("c_main").await;
    let join = client
        .join_with_otp(join_request(world.id("c_main"), &otp))
        .await;
    let (server, token) = match &join {
        Ok(response) => (
            response.server_id.parse::<Uuid>().ok(),
            response.bootstrap_token.clone(),
        ),
        Err(_) => (None, String::new()),
    };
    out.push_str(&format!(
        "join: {}\n",
        match &join {
            Ok(r) => format!("OK {}", token_text(&r.bootstrap_token)),
            Err(status) => status_text(status),
        }
    ));
    out.push_str(&enrolment_state(world, "the join").await);
    out.push('\n');
    let (text, _) = mint_row(world, &client, "mint", server, &token).await;
    out.push_str(&text);
    out.push('\n');
    out.push_str(&enrolment_state(world, "the mint").await);
    out.push('\n');
    let (text, _) = mint_row(
        world,
        &client,
        "mint again (the token was taken)",
        server,
        &token,
    )
    .await;
    out.push_str(&text);
    out.push('\n');
    out.push_str(&enrolment_state(world, "the second mint").await);
    out.push('\n');

    // a second join, aged past the lifetime of a token
    let otp = world.http_join_otp("c_main").await;
    let join = client
        .join_with_otp(join_request(world.id("c_main"), &otp))
        .await;
    let (server, token) = match &join {
        Ok(response) => (
            response.server_id.parse::<Uuid>().ok(),
            response.bootstrap_token.clone(),
        ),
        Err(_) => (None, String::new()),
    };
    out.push_str(&format!(
        "second join: {}\n",
        match &join {
            Ok(r) => format!("OK {}", token_text(&r.bootstrap_token)),
            Err(status) => status_text(status),
        }
    ));
    // (the test seam that ages the tokens is itself a statement on the table: not called when the table is not there)
    if state_text(world, "SELECT count(*)::bigint FROM bootstrap_tokens").await != "n/a" {
        enrollment
            .age_bootstrap_tokens(Duration::from_secs(40 * 60))
            .await;
    }
    out.push_str(&enrolment_state(world, "ageing the tokens by 40 minutes").await);
    out.push('\n');
    let (text, _) = mint_row(world, &client, "mint of an expired token", server, &token).await;
    out.push_str(&text);
    out.push('\n');
    out.push_str(&enrolment_state(world, "the expired mint").await);
    out.push('\n');

    // tokens that are not tokens
    for (label, token) in [
        ("empty token", String::new()),
        ("garbage token", "garbage".to_string()),
        (
            "well-formed token nobody issued",
            format!("{}:{}", world.id("s_secret"), Uuid::new_v4().simple()),
        ),
        (
            "token of another server's id",
            format!("{}:{}", Uuid::new_v4(), Uuid::new_v4().simple()),
        ),
    ] {
        let (text, _) = mint_row(world, &client, label, None, &token).await;
        out.push_str(&text);
        out.push('\n');
    }

    // a reconnect: the code of the owner, the call, the mint of its token
    let s_secret = world.id("s_secret");
    let otp = world.http_reconnect_otp("c_main", s_secret).await;
    let reconnect = client
        .reconnect_with_otp(reconnect_request(s_secret, &otp))
        .await;
    let token = match &reconnect {
        Ok(r) => r.bootstrap_token.clone(),
        Err(_) => String::new(),
    };
    out.push_str(&format!(
        "reconnect: {}\n",
        match &reconnect {
            Ok(r) => format!("OK {}", token_text(&r.bootstrap_token)),
            Err(status) => status_text(status),
        }
    ));
    out.push_str(&enrolment_state(world, "the reconnect").await);
    out.push('\n');
    let (text, _) = mint_row(
        world,
        &client,
        "mint after the reconnect",
        Some(s_secret),
        &token,
    )
    .await;
    out.push_str(&text);
    out.push('\n');
    out.push_str(&enrolment_state(world, "the reconnect's mint").await);
    out.push('\n');
    out
}

async fn situation_lines(situation: &Situation) -> String {
    let world = World::create().await;
    if situation.geo {
        world.seed_geo_rules().await;
    }
    if !situation.set.is_empty() {
        world.exec(situation.set).await;
    }
    let mut out = format!("== situation {}\n", situation.label);
    out.push_str(&format!(
        "   setup state: geo_blocks={} global={} licenses={} assignments={} bootstrap_tokens={} ca={}\n",
        state_text(&world, "SELECT count(*)::bigint FROM geo_blocks").await,
        state_text(&world, "SELECT count(*)::bigint FROM global_geo_blocks").await,
        state_text(&world, "SELECT count(*)::bigint FROM licenses").await,
        state_text(&world, "SELECT count(*)::bigint FROM server_license_assignments").await,
        state_text(&world, "SELECT count(*)::bigint FROM bootstrap_tokens").await,
        state_text(&world, "SELECT count(*)::bigint FROM ca_credentials").await,
    ));
    let reader = Arc::new(build_geoip(&geo_entries()));
    let ingress = Ingress::start_with(
        &world.app.state,
        IngressOptions {
            geoip: Some(reader),
            nats: None,
            redis: None,
        },
    )
    .await;
    out.push_str("-- hellos\n");
    out.push_str(&hello_lines(&world, &ingress).await);
    if situation.enrol {
        out.push_str("-- enrolment\n");
        out.push_str(&enrolment_lines(&world).await);
    }
    world.norm().text(&out)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_sraw7_the_agent_runtime_answers_the_same_before_and_after_its_statements_moved_behind_the_port()
 {
    let mut transcript = String::new();
    for situation in SITUATIONS {
        transcript.push_str(&situation_lines(situation).await);
    }
    if let Ok(path) = std::env::var("QA_SRAW7_OUT_AGENT") {
        std::fs::write(&path, &transcript).expect("write the transcript");
        return;
    }
    let recorded = std::fs::read_to_string(MATRIX_FILE).expect("the recorded transcript");
    let (recorded, now): (Vec<&str>, Vec<&str>) =
        (recorded.lines().collect(), transcript.lines().collect());
    for (i, (old, new)) in recorded.iter().zip(now.iter()).enumerate() {
        assert_eq!(old, new, "line {} of the transcript differs", i + 1);
    }
    assert_eq!(
        recorded.len(),
        now.len(),
        "the transcripts differ in length"
    );
}
