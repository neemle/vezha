//! VEZHA-29 S-RAW-7 QA: an EXTENSION of the dev's agent differential with new situations (the dev's own list is not repeated), valid on
//! BOTH trees (it uses only what exists before and after the move: the world, the ingress and enrolment servers of the ingress tests
//! and a probe connection). The transcript is written to `QA_SRAW7_QA_OUT` on the base tree (17ee4c99) and on the tip, and the two
//! files are compared by the QA (diff): a line that differs is a line the move owns. There is no recorded matrix in this file.

use super::*;

struct Situation {
    label: &'static str,
    geo: bool,
    /// Whether the enrolment calls run too.
    enrol: bool,
    set: &'static str,
}

const SITUATIONS: &[Situation] = &[
    Situation {
        label: "q01-servers-deleted-after-the-seed",
        geo: false,
        enrol: false,
        set: "DELETE FROM servers WHERE name IN ('s_secret', 's_total', 's_pinned')",
    },
    Situation {
        label: "q02-servers-moved-to-the-cluster-of-a-blocked-owner",
        geo: false,
        enrol: false,
        set: "UPDATE servers SET cluster_id = (SELECT id FROM clusters WHERE name = 'c_blocked') WHERE name IN ('s_total', 's_secret', 's_pinned')",
    },
    Situation {
        label: "q03-server-moved-to-the-cluster-of-an-owner-who-rejects",
        geo: false,
        enrol: false,
        set: "UPDATE servers SET cluster_id = (SELECT id FROM clusters WHERE name = 'c_reject') WHERE name IN ('s_pinned', 's_total')",
    },
    Situation {
        label: "q04-two-servers-share-one-identity-secret",
        geo: false,
        enrol: false,
        set: "UPDATE servers SET identity_secret = (SELECT identity_secret FROM servers WHERE name = 's_secret') WHERE name IN ('s_total', 's_pinned')",
    },
    Situation {
        label: "q05-every-owner-platform-paused",
        geo: false,
        enrol: false,
        set: "UPDATE app_users SET platform_paused = TRUE",
    },
    Situation {
        label: "q06-every-owner-platform-paused-and-admin",
        geo: false,
        enrol: false,
        set: "UPDATE app_users SET platform_paused = TRUE, is_admin = TRUE",
    },
    Situation {
        label: "q07-mismatch-policy-nullable-and-null",
        geo: false,
        enrol: false,
        set: "ALTER TABLE app_users ALTER COLUMN ip_mismatch_policy DROP NOT NULL; UPDATE app_users SET ip_mismatch_policy = NULL",
    },
    Situation {
        label: "q08-mismatch-policy-unknown-word",
        geo: false,
        enrol: false,
        set: "UPDATE app_users SET ip_mismatch_policy = 'banana'",
    },
    Situation {
        label: "q09-mismatch-policy-wrong-case-and-padding",
        geo: false,
        enrol: false,
        set: "UPDATE app_users SET ip_mismatch_policy = ' REJECT ' WHERE email = 'owner-reject@vezha.test'; UPDATE app_users SET ip_mismatch_policy = 'ignore' WHERE email = 'owner-ignore@vezha.test'; UPDATE app_users SET ip_mismatch_policy = '' WHERE email = 'owner@vezha.test'",
    },
    Situation {
        label: "q10-licences-end-today-and-yesterday",
        geo: false,
        enrol: false,
        set: "UPDATE licenses SET end_date = CURRENT_DATE WHERE id IN (SELECT license_id FROM server_license_assignments WHERE server_id IN (SELECT id FROM servers WHERE name IN ('s_total', 's_360'))); UPDATE licenses SET end_date = CURRENT_DATE - 1 WHERE id IN (SELECT license_id FROM server_license_assignments WHERE server_id IN (SELECT id FROM servers WHERE name = 's_pinned'))",
    },
    Situation {
        label: "q11-pinned-ip-null-and-blank",
        geo: false,
        enrol: false,
        set: "UPDATE servers SET pinned_ip = NULL WHERE name = 's_pinned'; UPDATE servers SET pinned_ip = '   ' WHERE name = 's_pinned_reject'",
    },
    Situation {
        label: "q12-collectors-json-garbled-and-huge",
        geo: false,
        enrol: false,
        set: "UPDATE clusters SET enabled_collectors_json = '{not json' WHERE name = 'c_main'; UPDATE clusters SET enabled_collectors_json = repeat('[\"cpu\",', 20000) WHERE name = 'c_reject'",
    },
    Situation {
        label: "q13-unknown-ingest-mode-in-the-row",
        geo: false,
        enrol: false,
        set: "UPDATE servers SET ingest_mode = 'Weird' WHERE name IN ('s_total', 's_pinned'); UPDATE servers SET ingest_mode = '' WHERE name = 's_360'",
    },
    Situation {
        label: "q14-a-live-and-an-expired-bootstrap-token-before-the-enrolment",
        geo: false,
        enrol: true,
        set: "INSERT INTO bootstrap_tokens (token_hash, server_id, expires_at) SELECT decode(md5(id::text) || md5(name), 'hex'), id, now() - interval '1 second' FROM servers WHERE name = 's_secret'; INSERT INTO bootstrap_tokens (token_hash, server_id, expires_at) SELECT decode(md5(name) || md5(id::text), 'hex'), id, now() + interval '5 minutes' FROM servers WHERE name = 's_secret'",
    },
    Situation {
        label: "q15-geo-rules-and-a-licence-table-with-an-owner-deleted",
        geo: true,
        enrol: false,
        set: "UPDATE app_users SET deleted_at = now() WHERE email = 'owner-geo@vezha.test'",
    },
    Situation {
        label: "q16-platform-paused-servers-everywhere",
        geo: false,
        enrol: false,
        set: "UPDATE servers SET platform_paused = TRUE",
    },
    Situation {
        label: "q17-the-pin-column-is-owned-by-a-trigger-that-rewrites-it",
        geo: false,
        enrol: false,
        set: "CREATE FUNCTION qa_rewrite() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.pinned_ip := 'rewritten'; RETURN NEW; END $$; CREATE TRIGGER qa_rewrite_pin BEFORE UPDATE OF pinned_ip ON servers FOR EACH ROW WHEN (NEW.pinned_ip IS NOT NULL) EXECUTE FUNCTION qa_rewrite()",
    },
    Situation {
        label: "q18-clusters-table-has-a-second-owner-column-value-null-collectors",
        geo: false,
        enrol: false,
        set: "UPDATE clusters SET enabled_collectors_json = NULL",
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
async fn qa_sraw7_the_extended_agent_transcript() {
    // opt-in: it writes a transcript for the QA to compare between two trees; it asserts nothing, so without the variable it does nothing
    let Ok(path) = std::env::var("QA_SRAW7_QA_OUT") else {
        return;
    };
    let mut transcript = String::new();
    for situation in SITUATIONS {
        transcript.push_str(&situation_lines(situation).await);
    }
    std::fs::write(&path, &transcript).expect("write the transcript");
}
