//! PostgreSQL as the oracle of the date-time facade (VEZHA-193, promoted from the throw-away
//! test of the VEZHA-52 phase 3 TL review).
//!
//! `datetime_tests.rs` pins the facade against golden tables that the removed chrono produced:
//! they prove "the same as before", not "right". Here the server decides what is right, so
//! there is no second implementation and no table to drift from:
//!
//! * `add_months` against `date + make_interval(months => n)` (day clamped to the end of the
//!   target month, leap years, the whole range of the facade, out of range on both sides);
//! * `timestamptz` round trips under 14 session time zones (zones with half-hour and 45-minute
//!   offsets, a date line on each side, DST, a changed rule): the instant that goes in is the
//!   instant that comes back, `EXTRACT(EPOCH)` agrees, and the text of `to_rfc3339` is what
//!   `to_char` prints for the same instant;
//! * offset and fraction strings read the way Postgres reads them: `parse_rfc3339` and
//!   `s::timestamptz` give the same instant for generated and for curated strings, and the
//!   one form the strict reader refuses (an offset without the colon, which Postgres accepts)
//!   stays refused.
//!
//! Database tier (`#[ignore]`d, needs `VEZHA_TEST_DATABASE_URL`, one disposable database per
//! test); the three tests take 20 to 30 seconds together, and they use a fixed seed, so a red
//! run is reproducible. The inputs are random inside the ranges; the batches are sized so that
//! the loops stay inside that time. A mutation of `add_months` (day clamping, leap years, the
//! range check) or of `from_micros` / `to_rfc3339` turns them red: VEZHA-193 tried one.

use super::connect_postgres;
use super::datetime::test_support::{from_micros, ymd};
use super::datetime::{self, Day, Timestamp};
use super::pg_test_harness::TestDb;

/// A small deterministic generator (splitmix64): no dependency, the same inputs on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A value in `lo..=hi`.
    fn range(&mut self, lo: i64, hi: i64) -> i64 {
        lo + (self.next() % ((hi - lo + 1) as u64)) as i64
    }
}

/// Fourteen session time zones: UTC, the extremes of the offset range (+14 and -12), half-hour
/// and 45-minute offsets, a 30-minute DST shift, a zone that skipped a day, a zone whose rule
/// changed several times, both hemispheres.
const ZONES: &[&str] = &[
    "UTC",
    "Europe/Paris",
    "Pacific/Kiritimati",
    "Etc/GMT+12",
    "Asia/Kolkata",
    "America/St_Johns",
    "Pacific/Chatham",
    "Australia/Lord_Howe",
    "Asia/Kathmandu",
    "America/Sao_Paulo",
    "Pacific/Apia",
    "Africa/Casablanca",
    "Europe/Dublin",
    "America/Caracas",
];

/// Batches of 500 additions (the first test), 300 instants (the second), 300 strings (the third).
const MONTH_BATCHES: i64 = 150;
const ZONE_BATCHES: i64 = 112;
const PARSE_BATCHES: i64 = 100;

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn add_months_agrees_with_postgres_date_plus_make_interval() {
    let db = TestDb::create().await.expect("test database");
    let client = connect_postgres(db.url(), "oracle-months")
        .await
        .expect("connect");
    let mut rng = Rng(0xC0FFEE);
    let mut compared = 0u64;
    let mut both_out_of_range = 0u64;
    for batch in 0..MONTH_BATCHES {
        let mut days: Vec<Day> = Vec::new();
        let mut months: Vec<i32> = Vec::new();
        for _ in 0..500 {
            // dates over the facade range, concentrated on month ends and leap days
            let y = match rng.range(0, 4) {
                0 => rng.range(1, 3000),
                1 => rng.range(-4700, 0),
                2 => rng.range(9000, 11000),
                3 => rng.range(250_000, 262_142),
                _ => rng.range(1800, 2200),
            } as i32;
            let m = rng.range(1, 12) as u32;
            // the Gregorian rule, extended backwards as Postgres does: a day that exists
            let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
            let last = [
                31,
                if leap { 29 } else { 28 },
                31,
                30,
                31,
                30,
                31,
                31,
                30,
                31,
                30,
                31,
            ][m as usize - 1];
            let d = match rng.range(0, 2) {
                0 => last,
                1 => rng.range(28, i64::from(last)) as u32,
                _ => rng.range(1, i64::from(last)) as u32,
            };
            let day = ymd(y, m, d);
            let n = match rng.range(0, 3) {
                0 => rng.range(0, 24),
                1 => rng.range(0, 5000),
                2 => rng.range(0, 3_200_000),
                _ => rng.range(0, 12 * 262_142 * 2),
            }
            .min(12 * (290_000 - i64::from(y))) as i32; // stay inside Postgres' own date range
            days.push(day);
            months.push(n);
        }
        let rows = client
            .query(
                "SELECT d, m, ((d + make_interval(months => m))::date) \
                 FROM unnest($1::date[], $2::int[]) AS t(d, m)",
                &[&days, &months],
            )
            .await
            .unwrap_or_else(|e| panic!("batch {batch}: {e:?}"));
        for (i, row) in rows.iter().enumerate() {
            let (d, m): (Day, i32) = (row.get(0), row.get(1));
            assert_eq!((d, m), (days[i], months[i]), "unnest keeps the order");
            let pg: Result<Day, _> = row.try_get(2);
            let ours = datetime::add_months(d, m as u32);
            match (pg, ours) {
                (Ok(pg), Some(ours)) => {
                    assert_eq!(ours, pg, "{} + {m} months", datetime::day_to_string(d));
                    compared += 1;
                }
                // Postgres computed something outside the facade's range (it reads as an
                // error): the facade must answer `None` as well
                (Err(_), None) => both_out_of_range += 1,
                (Err(_), Some(ours)) => panic!(
                    "{} + {m}: postgres out of range, ours {}",
                    datetime::day_to_string(d),
                    datetime::day_to_string(ours)
                ),
                (Ok(pg), None) => panic!(
                    "{} + {m}: ours is out of range, postgres answered {}",
                    datetime::day_to_string(d),
                    datetime::day_to_string(pg)
                ),
            }
        }
    }
    eprintln!("ORACLE months: compared {compared}, both out of range {both_out_of_range}");
    assert!(compared > 20_000, "too few comparisons: {compared}");
}

/// What `to_rfc3339` prints for an instant whose UTC text Postgres printed as
/// `YYYY-MM-DDTHH24:MI:SS.US`: the fraction in 0, 3 or 6 digits (never trimmed further) and `+00:00`.
fn expected_text(pg: &str) -> String {
    let (head, frac) = pg.split_at(19);
    let frac = &frac[1..];
    let mut s = head.to_string();
    if frac == "000000" {
    } else if frac.ends_with("000") {
        s.push('.');
        s.push_str(&frac[..3]);
    } else {
        s.push('.');
        s.push_str(frac);
    }
    s.push_str("+00:00");
    s
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn timestamptz_round_trips_and_texts_agree_with_postgres_in_14_session_zones() {
    let db = TestDb::create().await.expect("test database");
    let client = connect_postgres(db.url(), "oracle-ts")
        .await
        .expect("connect");
    let mut rng = Rng(0xBADC0DE);
    let mut round_trips = 0u64;
    let mut texts = 0u64;
    let mut offsets_read = 0u64;
    for batch in 0..ZONE_BATCHES {
        // every zone is visited: the batches go round the list, the instants are random
        let zone = ZONES[(batch as usize) % ZONES.len()];
        client
            .batch_execute(&format!("SET TIME ZONE '{zone}'"))
            .await
            .expect("set time zone");
        // microseconds since the unix epoch: modern, the years 0001..9999, around the year 2000,
        // and the full range of the facade
        let mut sent: Vec<Timestamp> = Vec::new();
        for _ in 0..300 {
            let micros = match rng.range(0, 3) {
                0 => rng.range(63_072_000_000_000, 4_102_444_800_000_000), // 1972..2100
                1 => rng.range(-62_135_596_800_000_000, 253_402_300_799_999_999),
                2 => 946_684_800_000_000 + rng.range(-5_000_000, 5_000_000),
                _ => rng.range(-180_000_000_000_000_000, 8_210_266_876_799_000_000),
            };
            sent.push(from_micros(micros));
        }
        let rows = client
            .query(
                "SELECT t, \
                        (EXTRACT(EPOCH FROM t) * 1000000)::bigint, \
                        to_char(t AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US'), \
                        to_char(t, 'YYYY-MM-DD\"T\"HH24:MI:SS.USTZH:TZM'), \
                        to_char(t, 'YYYY-MM-DD\"T\"HH24:MI:SS.USTZHTZM'), \
                        t::text \
                 FROM unnest($1::timestamptz[]) AS u(t)",
                &[&sent],
            )
            .await
            .unwrap_or_else(|e| panic!("batch {batch} zone {zone}: {e:?}"));
        for (i, row) in rows.iter().enumerate() {
            let echoed: Timestamp = row.get(0);
            assert_eq!(echoed, sent[i], "round trip in {zone}");
            round_trips += 1;
            let micros: i64 = row.get(1);
            assert_eq!(from_micros(micros), sent[i], "epoch micros in {zone}");
            // years 0001..9999: to_char prints no sign and four digits there
            if (-62_135_596_800_000_000..253_402_300_800_000_000).contains(&micros) {
                let utc_text: String = row.get(2);
                assert_eq!(
                    datetime::to_rfc3339(echoed),
                    expected_text(&utc_text),
                    "text in {zone}"
                );
                texts += 1;
            }
            // The offset Postgres prints for the zone, read back by the strict reader. Instants
            // before 1972 are skipped: their offsets can carry seconds (LMT), which `to_char` cuts.
            // The upper bound leaves 15 hours below the end of year 9999: in a UTC+14 zone `to_char`
            // prints the LOCAL time, and a later instant would print a five-digit year (VEZHA-193 QA).
            if (63_072_000_000_000..253_402_300_800_000_000 - 15 * 3_600 * 1_000_000)
                .contains(&micros)
            {
                let colon: String = row.get(3);
                let no_colon: String = row.get(4);
                assert_eq!(
                    datetime::parse_rfc3339(&colon),
                    Some(echoed),
                    "{colon} in {zone}"
                );
                // Postgres reads `+0530`; the strict reader needs the colon and says no, which is
                // why the customer list answers 400 for such a value (VEZHA-193)
                assert_eq!(
                    datetime::parse_rfc3339(&no_colon),
                    None,
                    "{no_colon} in {zone}"
                );
                // the server's own text form (a space, the offset's hours only when its minutes are 0)
                let pg_text: String = row.get(5);
                let reparsed: Timestamp = client
                    .query_one("SELECT $1::text::timestamptz", &[&pg_text])
                    .await
                    .expect("the server reads its own text")
                    .get(0);
                assert_eq!(reparsed, echoed, "{pg_text} in {zone}");
                offsets_read += 1;
            }
        }
    }
    eprintln!("ORACLE ts: round trips {round_trips}, text {texts}, offsets {offsets_read}");
    assert!(round_trips == ZONE_BATCHES as u64 * 300 && texts > 10_000 && offsets_read > 10_000);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn offset_and_fraction_strings_are_read_the_way_postgres_reads_them() {
    let db = TestDb::create().await.expect("test database");
    let client = connect_postgres(db.url(), "oracle-parse")
        .await
        .expect("connect");
    // curated forms first: the shapes a client sends (fractions of 1 to 6 digits, `Z` and `z`,
    // offsets from -12:00 to +14:00 with minutes, the space and the lower-case `t` of the strict reader)
    let curated = [
        "2030-06-15T10:20:30Z",
        "2030-06-15t10:20:30z",
        "2030-06-15 10:20:30Z",
        "2030-06-15T10:20:30.5Z",
        "2030-06-15T10:20:30.12Z",
        "2030-06-15T10:20:30.123Z",
        "2030-06-15T10:20:30.1234Z",
        "2030-06-15T10:20:30.12345Z",
        "2030-06-15T10:20:30.123456Z",
        "2030-06-15T10:20:30+05:30",
        "2030-06-15T10:20:30-03:30",
        "2030-06-15T10:20:30+05:45",
        "2030-06-15T10:20:30+14:00",
        "2030-06-15T10:20:30-12:00",
        "2030-06-15T10:20:30.999999+00:00",
        "2030-06-15T10:20:30-00:00",
        "2030-12-31T23:59:59.999999+14:00",
        "2030-01-01T00:00:00.000001-12:00",
        "0001-01-01T00:00:00Z",
        "9999-12-31T23:59:59.999999Z",
        "2024-02-29T12:00:00+01:00",
    ];
    let mut agree = 0u64;
    let rows = client
        .query(
            "SELECT s, s::timestamptz FROM unnest($1::text[]) AS u(s)",
            &[&curated.map(str::to_string).to_vec()],
        )
        .await
        .expect("curated strings");
    for row in rows {
        let s: String = row.get(0);
        let pg: Timestamp = row.get(1);
        assert_eq!(datetime::parse_rfc3339(&s), Some(pg), "curated {s}");
        agree += 1;
    }
    // then generated ones
    let mut rng = Rng(0x5EED);
    for _ in 0..PARSE_BATCHES {
        let mut strings: Vec<String> = Vec::new();
        for _ in 0..300 {
            let y = rng.range(1, 9999);
            let mo = rng.range(1, 12);
            let d = rng.range(1, 28);
            let (h, mi, s) = (rng.range(0, 23), rng.range(0, 59), rng.range(0, 59));
            let frac = match rng.range(0, 3) {
                0 => String::new(),
                1 => format!(".{:03}", rng.range(0, 999)),
                2 => format!(".{:06}", rng.range(0, 999_999)),
                _ => format!(".{}", rng.range(0, 9)),
            };
            let off = match rng.range(0, 3) {
                0 => "Z".to_string(),
                1 => format!(
                    "{}{:02}:{:02}",
                    if rng.range(0, 1) == 0 { '+' } else { '-' },
                    rng.range(0, 15),
                    rng.range(0, 59)
                ),
                2 => "+00:00".to_string(),
                _ => format!("-{:02}:30", rng.range(0, 12)),
            };
            strings.push(format!(
                "{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}{frac}{off}"
            ));
        }
        let rows = client
            .query(
                "SELECT s, s::timestamptz FROM unnest($1::text[]) AS u(s)",
                &[&strings],
            )
            .await
            .expect("generated strings");
        for row in rows {
            let s: String = row.get(0);
            let pg: Timestamp = row.get(1);
            assert_eq!(datetime::parse_rfc3339(&s), Some(pg), "strict {s}");
            agree += 1;
        }
    }
    eprintln!("ORACLE parse: {agree} strings read the same by Postgres and by parse_rfc3339");
    assert!(agree > 20_000, "too few strings: {agree}");
}
