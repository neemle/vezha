//! VEZHA-34 D2: characterization of the three B-rules of `grpc_modes` (`resolve_server_policy`,
//! `check_geo_blocks`, `compute_license_days` with `load_licence_of_server`) BEFORE they are split into a
//! loader (SQL, stays in the backend) and a pure decision (moves to `vezha_domain::policy`).
//!
//! Every test is a table over the REAL functions and the database world of the ingress tests (`World`: the
//! seeded servers, owners and licences, `seed_geo_rules`, the hand-built GeoIP database `build_geoip` /
//! `geo_entries`). The rows are the cases of the existing tests (`handshake_matrix`, `handshake_licence_matrix`,
//! `handshake_geo_matrix`, `geo_fail_closed_tests`, `ip_stick_tests`, the licence-days tests), written as the one
//! line of text the policy reads as (`ServerPolicy::probe`). The functions are reached through the TEST-ONLY
//! probes of `grpc_modes` (`resolve_server_policy_probe`, `check_geo_blocks_probe`), so the same tables run
//! unchanged against the split functions (same names, same SQL, same answers).
//!
//! A table collects EVERY row that differs and fails once with all of them (a mismatch is a finding, not the
//! first of several).

use super::*;

/// What a `ServerPolicy::probe` line is expected to say; the defaults are `s_total` of an ordinary owner.
#[derive(Clone, Copy)]
struct Want {
    mode: i32,
    reasons: &'static [i32],
    licence: i32,
    /// Days from the database's today to the end of the licence day (23:59:59 UTC).
    expires: Option<i64>,
    ip_policy: i32,
    pinned: &'static str,
    stick: bool,
    collectors: &'static [&'static str],
    owner: &'static str,
    geo: &'static str,
}

const WANT: Want = Want {
    mode: 1,
    reasons: &[],
    licence: 3,
    expires: Some(30),
    ip_policy: 3,
    pinned: "",
    stick: true,
    collectors: &[],
    owner: "active",
    geo: "none",
};

/// No licence is held: the policy tells ingest Ignore with the reason LicenseExpired.
const NO_LICENCE: Want = Want {
    mode: 2,
    reasons: &[1],
    licence: 0,
    expires: None,
    ..WANT
};

impl Want {
    fn render(&self, world: &World, effective_ip: &str) -> String {
        let expires = self.expires.map(|days| {
            datetime::unix_secs(datetime::end_of_day(datetime::plus_days(world.today, days)))
        });
        format!(
            "mode={} reasons={:?} licence={} expires={:?} ip_policy={} effective_ip={:?} pinned={:?} stick={} collectors={:?} owner={} geo={}",
            self.mode,
            self.reasons,
            self.licence,
            expires,
            self.ip_policy,
            effective_ip,
            self.pinned,
            self.stick,
            self.collectors,
            self.owner,
            self.geo,
        )
    }
}

/// A change to the seeded rows a case needs; undone after the case.
#[derive(Clone, Copy)]
enum Tweak {
    None,
    /// `servers.ip_stick_mode = FALSE` (the address is pinned and must stay).
    StickOff,
    /// `clusters.enabled_collectors_json` of the server's cluster.
    Collectors(&'static str),
}

struct Row {
    label: &'static str,
    server: &'static str,
    /// The client address the ingress resolved (`None`: it could not resolve one).
    ip: Option<&'static str>,
    tweak: Tweak,
    want: Want,
}

const fn row(
    label: &'static str,
    server: &'static str,
    ip: Option<&'static str>,
    want: Want,
) -> Row {
    Row {
        label,
        server,
        ip,
        tweak: Tweak::None,
        want,
    }
}

async fn apply(world: &World, server: &str, tweak: Tweak) {
    let id = world.id(server);
    match tweak {
        Tweak::None => {}
        Tweak::StickOff => {
            world
                .exec(&format!("UPDATE servers SET ip_stick_mode = FALSE WHERE id = '{id}'"))
                .await
        }
        Tweak::Collectors(json) => {
            world
                .exec(&format!(
                    "UPDATE clusters SET enabled_collectors_json = '{json}' WHERE id = (SELECT cluster_id FROM servers WHERE id = '{id}')"
                ))
                .await
        }
    }
}

async fn undo(world: &World, tweak: Tweak) {
    match tweak {
        Tweak::None => {}
        Tweak::StickOff => world.exec("UPDATE servers SET ip_stick_mode = TRUE").await,
        Tweak::Collectors(_) => {
            world
                .exec("UPDATE clusters SET enabled_collectors_json = NULL")
                .await
        }
    }
}

/// Runs the rows against `resolve_server_policy` and fails ONCE with every row that differs.
async fn check_policy_rows(
    world: &World,
    geoip: Option<&maxminddb::Reader<Vec<u8>>>,
    rows: &[Row],
) {
    let mut differ: Vec<String> = Vec::new();
    for r in rows {
        apply(world, r.server, r.tweak).await;
        let ip: Option<std::net::IpAddr> = r.ip.map(|ip| ip.parse().expect("an address"));
        let got = crate::grpc_modes::resolve_server_policy_probe(
            world.runtime(),
            world.id(r.server),
            ip,
            geoip,
        )
        .await;
        let want = r.want.render(world, r.ip.unwrap_or(""));
        if got != want {
            differ.push(format!(
                "{} ({}):\n   got  {got}\n   want {want}",
                r.label, r.server
            ));
        }
        undo(world, r.tweak).await;
    }
    assert!(
        differ.is_empty(),
        "rows that differ:\n{}",
        differ.join("\n")
    );
}

const ANY: Option<&str> = Some("198.51.100.7");

/// The licence, the pause, the ingest mode of the server row, the owner's standing and the owner's IP
/// policy, the pin and the collectors, with NO geo rule (so no GeoIP database is needed): the cases of
/// `handshake_matrix` / `handshake_licence_matrix` / `ip_stick_tests`.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn resolve_server_policy_is_pinned_without_geo_rules() {
    let world = World::create().await;
    let rows = [
        row("a Total licence", "s_total", ANY, WANT),
        row("a 360 licence", "s_360", ANY, Want { licence: 1, ..WANT }),
        row("a 720 licence", "s_720", ANY, Want { licence: 2, ..WANT }),
        row(
            "a level nobody knows licenses nothing",
            "s_bogus",
            ANY,
            NO_LICENCE,
        ),
        row("no assignment at all", "s_nolic", ANY, NO_LICENCE),
        row(
            "a licence that ended yesterday",
            "s_expired",
            ANY,
            NO_LICENCE,
        ),
        row(
            "a licence whose last day is today",
            "s_ends_today",
            ANY,
            Want {
                expires: Some(0),
                ..WANT
            },
        ),
        row(
            "a licence that has not started",
            "s_not_started",
            ANY,
            NO_LICENCE,
        ),
        row(
            "a cancelled licence (is_active off)",
            "s_inactive",
            ANY,
            NO_LICENCE,
        ),
        row("a deleted licence", "s_lic_deleted", ANY, NO_LICENCE),
        row("a paused licence", "s_lic_paused", ANY, NO_LICENCE),
        row(
            "a deactivated assignment",
            "s_assign_deactivated",
            ANY,
            NO_LICENCE,
        ),
        row(
            "an assignment that activates later",
            "s_assign_future",
            ANY,
            NO_LICENCE,
        ),
        row("two licences: the higher level wins", "s_two", ANY, WANT),
        row(
            "two licences, the newer one expired: the older one holds",
            "s_two_expired_newer",
            ANY,
            WANT,
        ),
        row(
            "the server is paused by the platform",
            "s_paused",
            ANY,
            Want {
                mode: 2,
                reasons: &[2],
                ..WANT
            },
        ),
        row(
            "the server row says Ignore",
            "s_ignore",
            ANY,
            Want { mode: 2, ..WANT },
        ),
        row(
            "paused and unlicensed: both reasons, licence first",
            "s_paused_nolic",
            ANY,
            Want {
                reasons: &[1, 2],
                ..NO_LICENCE
            },
        ),
        row(
            "a server of the second cluster of the owner",
            "s_other",
            ANY,
            WANT,
        ),
        // the owner's standing: the licence is not read for an owner who may not run agents
        row(
            "the owner is blocked",
            "s_blocked_owner",
            ANY,
            Want {
                owner: "blocked",
                ..NO_LICENCE
            },
        ),
        row(
            "the owner is deleted",
            "s_deleted_owner",
            ANY,
            Want {
                owner: "deleted",
                ..NO_LICENCE
            },
        ),
        row(
            "the owner is paused by the platform",
            "s_owner_paused",
            ANY,
            Want {
                owner: "platform-paused",
                ..NO_LICENCE
            },
        ),
        // the owner's IP mismatch policy is TOLD (1 Reject, 2 Ignore, 3 Allow, the default)
        row(
            "the owner's policy is Reject",
            "s_pinned_reject",
            ANY,
            Want {
                ip_policy: 1,
                pinned: "203.0.113.50",
                ..WANT
            },
        ),
        row(
            "the owner's policy is Ignore",
            "s_pinned_ignore",
            ANY,
            Want {
                ip_policy: 2,
                pinned: "203.0.113.50",
                ..WANT
            },
        ),
        // the pin: only with ip_stick_mode off does another address ignore the stream
        row(
            "pinned, the mode is on: another address is no mismatch",
            "s_pinned",
            ANY,
            Want {
                pinned: "203.0.113.50",
                ..WANT
            },
        ),
        Row {
            tweak: Tweak::StickOff,
            ..row(
                "pinned, the mode is off, another address: IP_MISMATCH",
                "s_pinned",
                ANY,
                Want {
                    mode: 2,
                    reasons: &[4],
                    pinned: "203.0.113.50",
                    stick: false,
                    ..WANT
                },
            )
        },
        Row {
            tweak: Tweak::StickOff,
            ..row(
                "pinned, the mode is off, the pinned address",
                "s_pinned",
                Some("203.0.113.50"),
                Want {
                    pinned: "203.0.113.50",
                    stick: false,
                    ..WANT
                },
            )
        },
        Row {
            tweak: Tweak::StickOff,
            ..row(
                "pinned, the mode is off, the pinned address spelled as IPv4-mapped IPv6",
                "s_pinned",
                Some("::ffff:203.0.113.50"),
                Want {
                    pinned: "203.0.113.50",
                    stick: false,
                    ..WANT
                },
            )
        },
        Row {
            tweak: Tweak::StickOff,
            ..row(
                "pinned, the mode is off, no address resolved",
                "s_pinned",
                None,
                Want {
                    pinned: "203.0.113.50",
                    stick: false,
                    ..WANT
                },
            )
        },
        Row {
            tweak: Tweak::StickOff,
            ..row(
                "no pin, the mode is off: nothing to differ from",
                "s_total",
                ANY,
                Want {
                    stick: false,
                    ..WANT
                },
            )
        },
        Row {
            tweak: Tweak::StickOff,
            ..row(
                "unlicensed AND ignored for the address: both reasons, in order",
                "s_nolic",
                ANY,
                Want {
                    stick: false,
                    ..NO_LICENCE
                },
            )
        },
        // the collectors of the cluster: as stored, whatever the names; unreadable text is none
        Row {
            tweak: Tweak::Collectors("[\"cpu\",\"memory\",\"bogus\"]"),
            ..row(
                "the cluster's collectors as stored",
                "s_total",
                ANY,
                Want {
                    collectors: &["cpu", "memory", "bogus"],
                    ..WANT
                },
            )
        },
        Row {
            tweak: Tweak::Collectors("not json"),
            ..row(
                "collectors that do not parse are none",
                "s_total",
                ANY,
                WANT,
            )
        },
    ];
    check_policy_rows(&world, None, &rows).await;

    // a server that does not exist is the fixed NotFound, with no row to read
    let missing = crate::grpc_modes::resolve_server_policy_probe(
        world.runtime(),
        Uuid::new_v4(),
        Some("198.51.100.7".parse().unwrap()),
        None,
    )
    .await;
    assert_eq!(missing, "status NotFound [0x000C0009] Server not found");
}

/// The geo check inside the policy: blocks of the owner and the global ones the ingress enforces, the causes
/// that make the check undecided (the policy is complete either way) and the order of the reasons: the cases of
/// `handshake_geo_matrix` and `geo_fail_closed_tests`.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn resolve_server_policy_is_pinned_with_geo_rules() {
    let world = World::create().await;
    world.seed_geo_rules().await;
    let reader = build_geoip(&geo_entries());
    let blocked = Want {
        mode: 2,
        reasons: &[3],
        ..WANT
    };
    let undecided = |cause| Want { geo: cause, ..WANT };
    let rows = [
        // global blocks: RU is `Ingress`, CN is `Total`, KP is `Business` (not enforced here)
        row("global RU (Ingress)", "s_total", Some("192.0.2.5"), blocked),
        row(
            "the loopback peer is RU",
            "s_total",
            Some("127.0.0.1"),
            blocked,
        ),
        row("global CN (Total)", "s_total", Some("100.64.1.1"), blocked),
        row(
            "global KP (Business): not enforced",
            "s_total",
            Some("100.65.1.1"),
            WANT,
        ),
        row("DE: no rule", "s_total", Some("198.51.100.7"), WANT),
        row("FR: no rule", "s_total", Some("100.66.0.9"), WANT),
        row(
            "an IPv4-mapped IPv6 address is the IPv4 address",
            "s_total",
            Some("::ffff:198.51.100.7"),
            WANT,
        ),
        row(
            "an IPv4-mapped IPv6 address of a blocked country",
            "s_total",
            Some("::ffff:192.0.2.5"),
            blocked,
        ),
        // the owner's own blocks, one per level
        row(
            "owner block Country US",
            "s_geo",
            Some("203.0.113.9"),
            blocked,
        ),
        row(
            "owner block Subdivision BY (DE / BY)",
            "s_geo",
            Some("198.51.100.7"),
            blocked,
        ),
        row(
            "owner block City Paris (FR)",
            "s_geo",
            Some("100.66.0.9"),
            blocked,
        ),
        row(
            "the owner has blocks, the address is in KP: none applies",
            "s_geo",
            Some("100.65.1.1"),
            WANT,
        ),
        row(
            "owner block Continent AS (KP)",
            "s_geo2",
            Some("100.65.1.1"),
            blocked,
        ),
        row(
            "owner block `de` in lower case is never `DE`",
            "s_geo2",
            Some("198.51.100.7"),
            WANT,
        ),
        // blocked together with the other reasons: licence, pause, mismatch come in this order
        row(
            "unlicensed and blocked: licence first",
            "s_nolic",
            Some("192.0.2.5"),
            Want {
                reasons: &[1, 3],
                ..NO_LICENCE
            },
        ),
        row(
            "paused and blocked",
            "s_paused",
            Some("192.0.2.5"),
            Want {
                reasons: &[2, 3],
                ..blocked
            },
        ),
        Row {
            tweak: Tweak::StickOff,
            ..row(
                "blocked and a mismatch: the block first",
                "s_pinned",
                Some("192.0.2.5"),
                Want {
                    reasons: &[3, 4],
                    pinned: "203.0.113.50",
                    stick: false,
                    ..blocked
                },
            )
        },
        row(
            "the geo rules are read even for an owner who may not run agents",
            "s_blocked_owner",
            Some("192.0.2.5"),
            Want {
                reasons: &[1, 3],
                owner: "blocked",
                ..NO_LICENCE
            },
        ),
        // the check cannot be made: the policy is complete, the cause is reported, nothing is blocked
        row(
            "an address the database has no record for",
            "s_total",
            Some("8.8.8.8"),
            undecided("address-not-found"),
        ),
        row(
            "a private address",
            "s_total",
            Some("10.1.2.3"),
            undecided("address-not-found"),
        ),
        row(
            "IPv6 against the IPv4 database",
            "s_total",
            Some("2001:db8::1"),
            undecided("ipv6-against-ipv4-database"),
        ),
        row(
            "no address resolved",
            "s_total",
            None,
            undecided("no-client-address"),
        ),
        row(
            "undecided and unlicensed: the rest of the policy stands",
            "s_nolic",
            Some("8.8.8.8"),
            Want {
                geo: "address-not-found",
                ..NO_LICENCE
            },
        ),
    ];
    check_policy_rows(&world, Some(&reader), &rows).await;

    // no GeoIP database while rules apply
    let rows = [
        row(
            "no database, rules apply",
            "s_total",
            Some("198.51.100.7"),
            undecided("no-geoip-database"),
        ),
        row(
            "no database, no address",
            "s_total",
            None,
            undecided("no-geoip-database"),
        ),
        row(
            "no database, the owner's own rules",
            "s_geo",
            Some("198.51.100.7"),
            undecided("no-geoip-database"),
        ),
    ];
    check_policy_rows(&world, None, &rows).await;

    // the block tables cannot be read: nobody can tell whether a rule applies
    world.exec("DROP TABLE global_geo_blocks").await;
    let rows = [row(
        "the global table is gone",
        "s_total",
        Some("198.51.100.7"),
        undecided("block-tables-unreadable"),
    )];
    check_policy_rows(&world, Some(&reader), &rows).await;
    world.exec("DROP TABLE geo_blocks").await;
    let rows = [row(
        "both tables are gone",
        "s_geo",
        Some("198.51.100.7"),
        undecided("block-tables-unreadable"),
    )];
    check_policy_rows(&world, Some(&reader), &rows).await;
}

/// `check_geo_blocks` on its own: what it does to `(mode, reasons)` and which cause it reports.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn check_geo_blocks_is_pinned() {
    let world = World::create().await;
    let reader = build_geoip(&geo_entries());
    let probe = |owner: &'static str, ip: Option<&'static str>, with_db: bool| {
        let world = &world;
        let reader = &reader;
        async move {
            crate::grpc_modes::check_geo_blocks_probe(
                world.runtime(),
                with_db.then_some(reader),
                ip.map(|ip| ip.parse().expect("an address")),
                world.id(owner),
            )
            .await
        }
    };
    let mut differ: Vec<String> = Vec::new();
    let mut expect = |label: &str, got: String, want: &str| {
        if got != want {
            differ.push(format!("{label}:\n   got  {got}\n   want {want}"));
        }
    };

    // no rule at all: nothing is blocked and neither the address nor the database is needed
    expect(
        "no rules, no database, no address",
        probe("owner", None, false).await,
        "mode=1 reasons=[] undecided=none",
    );
    expect(
        "no rules, the loopback",
        probe("owner", Some("127.0.0.1"), true).await,
        "mode=1 reasons=[] undecided=none",
    );
    world
        .exec("INSERT INTO global_geo_blocks (id, level, code, block_type) VALUES (gen_random_uuid(), 'Country', 'IR', 'Business')")
        .await;
    expect(
        "a Business block is not the ingress's",
        probe("owner", None, false).await,
        "mode=1 reasons=[] undecided=none",
    );

    world.seed_geo_rules().await;
    expect(
        "rules, the address is blocked (global)",
        probe("owner", Some("192.0.2.5"), true).await,
        "mode=2 reasons=[3] undecided=none",
    );
    expect(
        "rules, the address is allowed",
        probe("owner", Some("198.51.100.7"), true).await,
        "mode=1 reasons=[] undecided=none",
    );
    expect(
        "rules, an owner block (US)",
        probe("owner_geo", Some("203.0.113.9"), true).await,
        "mode=2 reasons=[3] undecided=none",
    );
    expect(
        "rules, another owner's block is not this owner's",
        probe("owner", Some("203.0.113.9"), true).await,
        "mode=1 reasons=[] undecided=none",
    );
    expect(
        "rules, a Continent block",
        probe("owner_geo2", Some("100.65.1.1"), true).await,
        "mode=2 reasons=[3] undecided=none",
    );
    expect(
        "rules, an unknown level never matches",
        probe("owner", Some("198.51.100.7"), true).await,
        "mode=1 reasons=[] undecided=none",
    );
    expect(
        "rules, no database",
        probe("owner", Some("198.51.100.7"), false).await,
        "mode=1 reasons=[] undecided=no-geoip-database",
    );
    expect(
        "rules, no address",
        probe("owner", None, true).await,
        "mode=1 reasons=[] undecided=no-client-address",
    );
    expect(
        "rules, no database and no address: the database is asked first",
        probe("owner", None, false).await,
        "mode=1 reasons=[] undecided=no-geoip-database",
    );
    expect(
        "rules, an unknown address",
        probe("owner", Some("8.8.8.8"), true).await,
        "mode=1 reasons=[] undecided=address-not-found",
    );
    expect(
        "rules, IPv6 against the IPv4 database",
        probe("owner", Some("2001:db8::1"), true).await,
        "mode=1 reasons=[] undecided=ipv6-against-ipv4-database",
    );
    expect(
        "rules, IPv4-mapped IPv6 is judged as IPv4",
        probe("owner", Some("::ffff:192.0.2.5"), true).await,
        "mode=2 reasons=[3] undecided=none",
    );

    world.exec("DROP TABLE global_geo_blocks").await;
    expect(
        "the global table is unreadable",
        probe("owner", Some("198.51.100.7"), true).await,
        "mode=1 reasons=[] undecided=block-tables-unreadable",
    );
    world.exec("DROP TABLE geo_blocks").await;
    expect(
        "both tables are unreadable",
        probe("owner_geo", Some("198.51.100.7"), true).await,
        "mode=1 reasons=[] undecided=block-tables-unreadable",
    );
    assert!(
        differ.is_empty(),
        "rows that differ:\n{}",
        differ.join("\n")
    );
}

/// One row of the licence table: the server, the days the metric says, the unknown levels, the nearest end and the
/// winner (level and last day), the dates as offsets from the database's today.
struct LicRow(
    &'static str,
    &'static str,
    usize,
    Option<&'static str>,
    Option<(&'static str, &'static str)>,
);

/// `compute_license_days` and the loader under it (`load_licence_of_server`) for every licence shape the
/// ingress world seeds: the cases of `handshake_licence_matrix` and the licence-days tests.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn compute_license_days_and_the_licence_loader_are_pinned() {
    let world = World::create().await;
    // (server, days, unknown levels, the nearest end, the winner: level and last day)
    let table: &[LicRow] = &[
        LicRow("s_total", "30", 0, Some("+30d"), Some(("Total", "+30d"))),
        LicRow("s_360", "30", 0, Some("+30d"), Some(("360", "+30d"))),
        LicRow("s_720", "30", 0, Some("+30d"), Some(("720", "+30d"))),
        LicRow("s_bogus", "-1", 1, None, None),
        LicRow("s_nolic", "-1", 0, None, None),
        LicRow("s_expired", "-1", 0, None, None),
        LicRow(
            "s_ends_today",
            "0",
            0,
            Some("today"),
            Some(("Total", "today")),
        ),
        LicRow("s_not_started", "-1", 0, None, None),
        LicRow("s_inactive", "-1", 0, None, None),
        LicRow("s_lic_deleted", "-1", 0, None, None),
        LicRow("s_lic_paused", "-1", 0, None, None),
        LicRow("s_assign_deactivated", "-1", 0, None, None),
        LicRow("s_assign_future", "-1", 0, None, None),
        LicRow("s_two", "30", 0, Some("+30d"), Some(("Total", "+30d"))),
        LicRow(
            "s_two_expired_newer",
            "30",
            0,
            Some("+30d"),
            Some(("Total", "+30d")),
        ),
    ];
    let mut differ: Vec<String> = Vec::new();
    for LicRow(server, days, unknown, nearest, winner) in table {
        let id = world.id(server);
        let got_days = crate::grpc_modes::compute_license_days(world.runtime(), id).await;
        if got_days.to_string() != *days {
            differ.push(format!("{server}: days got {got_days}, want {days}"));
        }
        let held = crate::grpc_modes::load_licence_of_server(world.runtime(), id)
            .await
            .expect("the loader reads");
        let got_unknown = held.unknown_levels;
        let got_nearest = held.nearest_end.map(|d| world.day_offset(d));
        let got_winner = held
            .licence
            .map(|l| (l.level.canonical(), world.day_offset(l.expires_on)));
        let got_judged = held.judged_on.map(|d| world.day_offset(d));
        if got_unknown != *unknown
            || got_nearest.as_deref() != *nearest
            || got_winner.as_ref().map(|(l, d)| (*l, d.as_str())) != *winner
        {
            differ.push(format!(
                "{server}: unknown {got_unknown} nearest {got_nearest:?} winner {got_winner:?}, want {unknown} {nearest:?} {winner:?}"
            ));
        }
        // the loader judges by the database's date: a server with an assignment says which day that was
        let want_judged = if *server == "s_nolic" {
            None
        } else {
            Some("today")
        };
        if got_judged.as_deref() != want_judged {
            differ.push(format!(
                "{server}: judged on {got_judged:?}, want {want_judged:?}"
            ));
        }
    }
    // a server that does not exist holds nothing
    let nobody = Uuid::new_v4();
    if crate::grpc_modes::compute_license_days(world.runtime(), nobody).await != -1.0 {
        differ.push("an unknown server: days is not -1".to_string());
    }
    // the licence tables cannot be read: the metric says -1, the loader's error stays an error
    world
        .exec("DROP TABLE server_license_assignments CASCADE")
        .await;
    if crate::grpc_modes::compute_license_days(world.runtime(), world.id("s_total")).await != -1.0 {
        differ.push("an unreadable assignment table: days is not -1".to_string());
    }
    assert!(
        crate::grpc_modes::load_licence_of_server(world.runtime(), world.id("s_total"))
            .await
            .is_err(),
        "the loader reports the failed statement"
    );
    assert!(
        differ.is_empty(),
        "rows that differ:\n{}",
        differ.join("\n")
    );
}

/// Two licences that overlap with DIFFERENT last days: the agent is told the WINNER's level and last day
/// (`resolve_server_policy`), while the licence-days metric counts to the NEAREST last day among the licences
/// that count (`compute_license_days`, as before VEZHA-162). The seeded world has no such server (its overlapping
/// licences end on the same day), so a rule that mixed the two up was not seen by any other test (VEZHA-34 D2: the
/// planted failure M7 survived every database test until this one).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_metric_counts_to_the_nearest_end_while_the_agent_is_told_the_winners() {
    let world = World::create().await;
    let (long, short) = (Uuid::new_v4(), Uuid::new_v4());
    world
        .exec(&format!(
            "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, is_active, deleted_at, paused_at)
               VALUES ('{long}', '{owner}', 'Total', CURRENT_DATE - 30, 1, CURRENT_DATE + 90, '{root}', TRUE, NULL, NULL),
                      ('{short}', '{owner}', '360', CURRENT_DATE - 30, 1, CURRENT_DATE + 10, '{root}', TRUE, NULL, NULL);
             INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, deactivated_at)
               VALUES (gen_random_uuid(), '{server}', '{long}', CURRENT_DATE - 30, NULL),
                      (gen_random_uuid(), '{server}', '{short}', CURRENT_DATE - 20, NULL);",
            owner = world.id("owner"),
            root = world.id("root"),
            server = world.id("s_nolic"),
        ))
        .await;
    let id = world.id("s_nolic");
    assert_eq!(
        crate::grpc_modes::compute_license_days(world.runtime(), id).await,
        10.0,
        "the metric counts to the nearest last day"
    );
    let held = crate::grpc_modes::load_licence_of_server(world.runtime(), id)
        .await
        .expect("the loader reads");
    assert_eq!(
        held.nearest_end.map(|d| world.day_offset(d)).as_deref(),
        Some("+10d")
    );
    assert_eq!(
        held.licence
            .map(|l| (l.level.canonical(), world.day_offset(l.expires_on))),
        Some(("Total", "+90d".to_string())),
        "the winner is the higher level with its own last day"
    );
    let line = crate::grpc_modes::resolve_server_policy_probe(
        world.runtime(),
        id,
        Some("198.51.100.7".parse().unwrap()),
        None,
    )
    .await;
    let want = Want {
        expires: Some(90),
        ..WANT
    }
    .render(&world, "198.51.100.7");
    assert_eq!(
        line, want,
        "the agent is told the winner's level and last day"
    );
}
