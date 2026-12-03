//! GET and table walks (VEZHA-208 S4b) over an in-memory MIB, through the production request encoder and
//! response decoder: what is read, and what a hostile or broken agent is stopped by (loops, endless
//! tables, huge tables, answers that do not answer the question).

use super::message::{RequestKind, Value, ERR_NO_SUCH_NAME};
use super::oid::Oid;
use super::testkit::*;
use super::transport::SnmpError;
use super::walk::{
    get_scalars, walk_table, Budget, Rows, MAX_COLUMNS_PER_REQUEST, MAX_GET_CHUNK,
    MAX_REQUESTS_PER_RUN,
};

fn col(c: u32) -> Oid {
    oid(&format!("1.3.6.1.2.1.2.2.1.{c}"))
}

fn table_mib(cols: &[u32], rows: u32) -> Mib {
    let mut m = Mib::new();
    for &c in cols {
        for r in 1..=rows {
            m.set(
                &format!("1.3.6.1.2.1.2.2.1.{c}.{r}"),
                Value::Counter32(c * 1000 + r),
            );
        }
    }
    m
}

fn walk(
    session: &mut MibSession,
    cols: &[u32],
    max_rows: usize,
    reps: u32,
) -> Result<Rows, SnmpError> {
    let columns: Vec<Oid> = cols.iter().map(|c| col(*c)).collect();
    walk_table(session, &columns, max_rows, reps, &mut Budget::new(100_000))
}

fn kinds(session: &MibSession) -> Vec<RequestKind> {
    session.requests.iter().map(|(k, _)| *k).collect()
}

// ---- GET -------------------------------------------------------------------------------------------------

fn scalars(n: u32) -> (Mib, Vec<Oid>) {
    let mut m = Mib::new();
    let mut names = Vec::new();
    for i in 1..=n {
        let name = format!("1.3.6.1.4.1.99.{i}.0");
        m.set(&name, s(&format!("value number {i}")));
        names.push(oid(&name));
    }
    (m, names)
}

#[test]
fn get_returns_the_values_and_leaves_out_what_the_agent_has_none_for() {
    let (mut mib, mut names) = scalars(3);
    mib.entries.remove(&names[1]);
    names.push(oid("1.3.6.1.4.1.99.77.0"));
    let mut session = MibSession::new(mib);
    let got = get_scalars(&mut session, &names, &mut Budget::new(100)).unwrap();
    assert_eq!(got.len(), 2);
    assert_eq!(got[&names[0]], s("value number 1"));
    assert!(!got.contains_key(&names[1]) && !got.contains_key(&names[3]));
    assert_eq!(session.requests, vec![(RequestKind::Get, 4)]);
}

#[test]
fn many_names_go_in_chunks_of_sixteen() {
    let (mib, names) = scalars(40);
    let mut session = MibSession::new(mib);
    let got = get_scalars(&mut session, &names, &mut Budget::new(100)).unwrap();
    assert_eq!(got.len(), 40);
    let sizes: Vec<usize> = session.requests.iter().map(|(_, n)| *n).collect();
    assert_eq!(sizes, vec![MAX_GET_CHUNK, MAX_GET_CHUNK, 8]);
}

#[test]
fn a_too_big_answer_halves_the_chunk_until_it_fits() {
    let (mib, names) = scalars(16);
    // about 31 octets a binding: 16 and 8 do not fit in 200, 4 do
    let mut session = MibSession::new(mib).max_size(200);
    let got = get_scalars(&mut session, &names, &mut Budget::new(1000)).unwrap();
    assert_eq!(got.len(), 16);
    let sizes: Vec<usize> = session.requests.iter().map(|(_, n)| *n).collect();
    assert_eq!(&sizes[..3], &[16, 8, 4]);
    assert!(sizes[3..].iter().all(|n| *n == 4));
}

#[test]
fn a_binding_too_big_on_its_own_is_an_error() {
    let (mib, names) = scalars(3);
    let mut session = MibSession::new(mib).max_size(40);
    assert_eq!(
        get_scalars(&mut session, &names, &mut Budget::new(1000)),
        Err(SnmpError("too_big"))
    );
    let sizes: Vec<usize> = session.requests.iter().map(|(_, n)| *n).collect();
    assert_eq!(sizes, vec![3, 1]);
}

#[test]
fn a_v1_style_no_such_name_drops_that_binding_and_asks_for_the_rest() {
    let (mib, names) = scalars(4);
    let mut session = MibSession::new(mib).tampering(|n, r| {
        if n == 1 {
            r.error_status = ERR_NO_SUCH_NAME;
            r.error_index = 2;
        }
    });
    let got = get_scalars(&mut session, &names, &mut Budget::new(100)).unwrap();
    assert_eq!(got.len(), 3);
    assert!(!got.contains_key(&names[1]));
    let sizes: Vec<usize> = session.requests.iter().map(|(_, n)| *n).collect();
    assert_eq!(sizes, vec![4, 3]);
}

#[test]
fn a_no_such_name_that_names_no_binding_is_a_bad_response() {
    for index in [0u32, 3, 9, u32::MAX] {
        let (mib, names) = scalars(2);
        let mut session = MibSession::new(mib).tampering(move |_, r| {
            r.error_status = ERR_NO_SUCH_NAME;
            r.error_index = index;
        });
        assert_eq!(
            get_scalars(&mut session, &names, &mut Budget::new(100)),
            Err(SnmpError("response")),
            "{index}"
        );
        assert_eq!(
            session.requests.len(),
            1,
            "no second request on a bad answer"
        );
    }
}

#[test]
fn a_device_that_answers_one_binding_at_a_time_is_stopped_at_the_request_cap() {
    let mut session =
        MibSession::new(table_mib(&[10], 5000)).tampering(|_, r| r.varbinds.truncate(1));
    let columns = [col(10)];
    let r = walk_table(
        &mut session,
        &columns,
        1_000_000,
        10,
        &mut Budget::new(1_000_000),
    );
    assert_eq!(r, Err(SnmpError("limit")));
    assert_eq!(session.requests.len(), MAX_REQUESTS_PER_RUN);
    // and the same for GET: 17 chunks of names would be over the cap only past 256, so it is not hit
    let (mib, names) = scalars(40);
    let mut session = MibSession::new(mib);
    assert!(get_scalars(&mut session, &names, &mut Budget::new(1000)).is_ok());
}

#[test]
fn an_answer_to_another_question_is_refused() {
    let (mib, names) = scalars(3);
    for (what, tamper) in [
        ("a renamed binding", 0),
        ("a missing binding", 1),
        ("an extra binding", 2),
        ("the order swapped", 3),
    ] {
        let mut session = MibSession::new(mib.clone()).tampering(move |_, r| match tamper {
            0 => r.varbinds[1].name = oid("1.3.6.1.4.1.99.9.0"),
            1 => {
                r.varbinds.pop();
            }
            2 => r.varbinds.push(r.varbinds[0].clone()),
            _ => r.varbinds.swap(0, 2),
        });
        let r = get_scalars(&mut session, &names, &mut Budget::new(100));
        // the decoder's own limit refuses the extra binding before the walk sees it
        assert!(r == Err(SnmpError("response")), "{what}: {r:?}");
    }
}

#[test]
fn an_agent_error_is_a_class_not_text() {
    for (status, class) in [
        (3u8, "snmp_error"),
        (4, "snmp_error"),
        (5, "snmp_error"),
        (6, "snmp_error"),
        (18, "snmp_error"),
    ] {
        let (mib, names) = scalars(2);
        let mut session = MibSession::new(mib).tampering(move |_, r| {
            r.error_status = status;
            r.error_index = 1;
        });
        assert_eq!(
            get_scalars(&mut session, &names, &mut Budget::new(100)),
            Err(SnmpError(class))
        );
    }
}

#[test]
fn the_budget_counts_what_arrives_and_stops_the_run() {
    let mut b = Budget::new(10);
    assert!(b.take(4).is_ok());
    assert!(b.take(6).is_ok());
    assert_eq!(b.left(), 0);
    assert_eq!(b.take(1), Err(SnmpError("limit")));
    assert_eq!(b.used, 10);
    let (mib, names) = scalars(16);
    let mut session = MibSession::new(mib);
    assert_eq!(
        get_scalars(&mut session, &names, &mut Budget::new(5)),
        Err(SnmpError("limit"))
    );
}

// ---- walks -----------------------------------------------------------------------------------------------

#[test]
fn a_table_is_read_by_getbulk_in_rows() {
    let mut session = MibSession::new(table_mib(&[10, 14, 16], 25));
    let rows = walk(&mut session, &[10, 14, 16], 100, 10).unwrap();
    assert!(!rows.truncated);
    assert_eq!(rows.rows.len(), 25);
    for r in 1..=25u32 {
        assert_eq!(
            rows.rows[&vec![r]],
            vec![
                Some(Value::Counter32(10_000 + r)),
                Some(Value::Counter32(14_000 + r)),
                Some(Value::Counter32(16_000 + r)),
            ],
            "row {r}"
        );
    }
    // 10 rows, 10 rows, the last 5 and the first name past each column
    assert_eq!(session.requests.len(), 3);
    assert!(kinds(&session).iter().all(|k| matches!(
        k,
        RequestKind::GetBulk {
            non_repeaters: 0,
            max_repetitions: 10
        }
    )));
    assert_eq!(session.requests[0].1, 3, "the three columns in one request");
}

#[test]
fn more_columns_than_one_request_holds_are_walked_in_groups() {
    let cols: Vec<u32> = (3..=14).collect();
    assert!(cols.len() > MAX_COLUMNS_PER_REQUEST);
    let mut session = MibSession::new(table_mib(&cols, 12));
    let rows = walk(&mut session, &cols, 100, 5).unwrap();
    assert_eq!(rows.rows.len(), 12);
    for (ci, c) in cols.iter().enumerate() {
        for r in 1..=12u32 {
            assert_eq!(
                rows.rows[&vec![r]][ci],
                Some(Value::Counter32(c * 1000 + r))
            );
        }
    }
    assert!(session
        .requests
        .iter()
        .all(|(_, n)| *n <= MAX_COLUMNS_PER_REQUEST));
}

#[test]
fn a_sparse_column_leaves_holes_and_does_not_end_the_walk() {
    let mut mib = table_mib(&[10], 10);
    for r in 1..=3 {
        mib.set(&format!("1.3.6.1.2.1.2.2.1.14.{r}"), Value::Counter32(r));
    }
    let mut session = MibSession::new(mib);
    let rows = walk(&mut session, &[10, 14], 100, 4).unwrap();
    assert_eq!(rows.rows.len(), 10);
    assert!(rows.rows[&vec![2]][1].is_some());
    assert!(rows.rows[&vec![7]][1].is_none());
    assert!(rows.rows[&vec![7]][0].is_some());
}

#[test]
fn a_table_that_ends_the_mib_ends_at_end_of_mib_view() {
    let mut mib = Mib::new();
    for r in 1..=5 {
        mib.set(&format!("1.3.6.1.2.1.2.2.1.10.{r}"), Value::Counter32(r));
    }
    let mut session = MibSession::new(mib);
    let rows = walk(&mut session, &[10], 100, 10).unwrap();
    assert_eq!(rows.rows.len(), 5);
}

#[test]
fn indexes_of_several_components_are_kept_whole() {
    let mut mib = Mib::new();
    for (a, b) in [(1, 4), (1, 9), (2, 4)] {
        mib.set(
            &format!("1.3.6.1.2.1.2.2.1.10.{a}.{b}"),
            Value::Counter32(a * 10 + b),
        );
    }
    let mut session = MibSession::new(mib);
    let rows = walk(&mut session, &[10], 100, 10).unwrap();
    let keys: Vec<Vec<u32>> = rows.rows.keys().cloned().collect();
    assert_eq!(keys, vec![vec![1, 4], vec![1, 9], vec![2, 4]]);
}

#[test]
fn the_row_cap_cuts_the_table_and_says_so() {
    let mut session = MibSession::new(table_mib(&[10, 14], 50));
    let rows = walk(&mut session, &[10, 14], 7, 10).unwrap();
    assert_eq!(rows.rows.len(), 7);
    assert!(rows.truncated);
    assert!(rows.rows.keys().all(|k| k[0] <= 7), "the first seven rows");
    // a table of exactly the cap is not truncated
    let mut session = MibSession::new(table_mib(&[10], 7));
    let rows = walk(&mut session, &[10], 7, 10).unwrap();
    assert_eq!((rows.rows.len(), rows.truncated), (7, false));
}

#[test]
fn a_huge_table_costs_a_few_requests_under_a_row_cap() {
    let mut session = MibSession::new(table_mib(&[10, 14], 20_000));
    let rows = walk(&mut session, &[10, 14], 50, 10).unwrap();
    assert!(rows.truncated);
    assert_eq!(rows.rows.len(), 50);
    assert!(
        session.requests.len() <= 8,
        "{} requests",
        session.requests.len()
    );
}

#[test]
fn a_walk_that_would_never_end_is_stopped_by_the_budget() {
    let mut session = MibSession::new(table_mib(&[10], 5000));
    let columns = [col(10)];
    let mut budget = Budget::new(300);
    assert_eq!(
        walk_table(&mut session, &columns, 1_000_000, 10, &mut budget),
        Err(SnmpError("limit"))
    );
    assert!(budget.used <= 300 + 10);
}

// ---- hostile answers ---------------------------------------------------------------------------------------

#[test]
fn a_column_that_goes_back_is_a_loop() {
    let mut session = MibSession::new(table_mib(&[10], 30)).tampering(|n, r| {
        if n == 2 {
            // the second answer repeats the first one's names
            for (i, vb) in r.varbinds.iter_mut().enumerate() {
                vb.name = oid(&format!("1.3.6.1.2.1.2.2.1.10.{}", i + 1));
            }
        }
    });
    assert_eq!(
        walk(&mut session, &[10], 100, 5),
        Err(SnmpError("walk_loop"))
    );
}

#[test]
fn a_column_that_stands_still_is_a_loop() {
    let mut session = MibSession::new(table_mib(&[10], 30)).tampering(|_, r| {
        for vb in r.varbinds.iter_mut() {
            vb.name = oid("1.3.6.1.2.1.2.2.1.10.3");
        }
    });
    assert_eq!(
        walk(&mut session, &[10], 100, 5),
        Err(SnmpError("walk_loop"))
    );
}

#[test]
fn a_name_that_is_not_after_the_one_asked_from_is_a_loop() {
    // the second answer starts at the very name the column was asked from (row 5 of 5 rows read so far):
    // not after it
    let mut session = MibSession::new(table_mib(&[10], 30)).tampering(|n, r| {
        if n == 2 {
            r.varbinds[0].name = oid("1.3.6.1.2.1.2.2.1.10.5");
        }
    });
    assert_eq!(
        walk(&mut session, &[10], 100, 5),
        Err(SnmpError("walk_loop"))
    );
}

#[test]
fn a_name_under_the_column_but_before_the_first_row_is_a_row_and_the_walk_goes_on() {
    // .10.0 sorts after the column and before .10.1: a legal first answer, with the index [0]
    let mut session = MibSession::new(table_mib(&[10], 6)).tampering(|n, r| {
        if n == 1 {
            r.varbinds[0].name = oid("1.3.6.1.2.1.2.2.1.10.0");
        }
    });
    let rows = walk(&mut session, &[10], 100, 5).unwrap();
    assert!(rows.rows.contains_key(&vec![0]));
    assert_eq!(
        rows.rows.len(),
        6,
        "[0] and the rows 2 to 6 the answers carried"
    );
}

#[test]
fn an_agent_that_invents_rows_for_ever_is_stopped_by_the_row_cap_and_by_the_budget() {
    let make = || {
        MibSession::new(table_mib(&[10], 1)).tampering(|n, r| {
            // every answer is 10 fresh rows under the column, strictly increasing, never leaving it
            for (i, vb) in r.varbinds.iter_mut().enumerate() {
                vb.name = oid(&format!("1.3.6.1.2.1.2.2.1.10.{}", 1000 + n * 20 + i));
                vb.value = Value::Counter32(1);
            }
            while r.varbinds.len() < 10 {
                let i = r.varbinds.len();
                r.varbinds.push(super::message::VarBind {
                    name: oid(&format!("1.3.6.1.2.1.2.2.1.10.{}", 1000 + n * 20 + i)),
                    value: Value::Counter32(1),
                });
            }
        })
    };
    let rows = walk_table(&mut make(), &[col(10)], 40, 10, &mut Budget::new(100_000)).unwrap();
    assert!(rows.truncated);
    assert_eq!(rows.rows.len(), 40);
    assert_eq!(
        walk_table(
            &mut make(),
            &[col(10)],
            1_000_000,
            10,
            &mut Budget::new(200)
        ),
        Err(SnmpError("limit"))
    );
}

#[test]
fn an_answer_with_nothing_in_it_ends_the_columns() {
    let mut session = MibSession::new(table_mib(&[10], 30)).tampering(|n, r| {
        if n == 2 {
            r.varbinds.clear();
        }
    });
    let rows = walk(&mut session, &[10], 100, 5).unwrap();
    assert_eq!(rows.rows.len(), 5, "what the first answer gave");
    assert_eq!(session.requests.len(), 2);
}

#[test]
fn an_exception_inside_a_walk_ends_that_column() {
    let mut session = MibSession::new(table_mib(&[10, 14], 30)).tampering(|n, r| {
        if n == 2 {
            // the answer's column-14 bindings become noSuchObject
            for (i, vb) in r.varbinds.iter_mut().enumerate() {
                if i % 2 == 1 {
                    vb.value = Value::NoSuchObject;
                }
            }
        }
    });
    let rows = walk(&mut session, &[10, 14], 100, 5).unwrap();
    assert!(rows.rows.len() >= 10);
    let with_14 = rows.rows.values().filter(|c| c[1].is_some()).count();
    assert_eq!(with_14, 5, "column 14 stopped at the exception");
}

#[test]
fn a_device_that_refuses_getbulk_is_walked_with_getnext() {
    let mut session = MibSession::new(table_mib(&[10, 14], 6)).tampering(|n, r| {
        if n == 1 {
            r.error_status = 5; // genErr to the first GETBULK
            r.error_index = 0;
        }
    });
    let rows = walk(&mut session, &[10, 14], 100, 10).unwrap();
    assert_eq!(rows.rows.len(), 6);
    let k = kinds(&session);
    assert!(matches!(k[0], RequestKind::GetBulk { .. }));
    assert!(k[1..].iter().all(|k| *k == RequestKind::GetNext));
}

#[test]
fn a_device_that_refuses_both_is_an_error_class() {
    let mut session = MibSession::new(table_mib(&[10], 6)).tampering(|_, r| {
        r.error_status = 5;
        r.error_index = 0;
    });
    assert_eq!(
        walk(&mut session, &[10], 100, 10),
        Err(SnmpError("snmp_error"))
    );
    assert_eq!(
        session.requests.len(),
        2,
        "one GETBULK, one GETNEXT, then it gives up"
    );
}

#[test]
fn under_getnext_a_v1_no_such_name_is_the_end_of_that_column() {
    let mut session = MibSession::new(table_mib(&[10, 14], 4)).tampering(|n, r| {
        if n == 1 {
            r.error_status = 5;
            r.error_index = 0;
        } else if n == 4 {
            // the fourth answer (the third GETNEXT): column 14 has nothing after its row 2
            r.error_status = ERR_NO_SUCH_NAME;
            r.error_index = 2;
        }
    });
    let rows = walk(&mut session, &[10, 14], 100, 10).unwrap();
    assert_eq!(rows.rows.len(), 4);
    assert_eq!(rows.rows.values().filter(|c| c[1].is_some()).count(), 2);
}

#[test]
fn a_too_big_bulk_answer_halves_the_repetitions() {
    let mut session = MibSession::new(table_mib(&[10, 14, 16], 40)).max_size(220);
    let rows = walk(&mut session, &[10, 14, 16], 100, 16).unwrap();
    assert_eq!(rows.rows.len(), 40);
    let reps: Vec<u32> = kinds(&session)
        .iter()
        .filter_map(|k| match k {
            RequestKind::GetBulk {
                max_repetitions, ..
            } => Some(*max_repetitions),
            _ => None,
        })
        .collect();
    assert_eq!(&reps[..2], &[16, 8]);
    assert!(
        reps.windows(2).all(|w| w[1] <= w[0]),
        "it never grows back: {reps:?}"
    );
}

#[test]
fn a_bulk_binding_too_big_on_its_own_is_an_error() {
    let mut session = MibSession::new(table_mib(&[10], 5)).max_size(30);
    assert_eq!(walk(&mut session, &[10], 100, 4), Err(SnmpError("too_big")));
}

#[test]
fn a_walk_of_no_columns_does_nothing() {
    let mut session = MibSession::new(Mib::new());
    let rows = walk_table(&mut session, &[], 10, 10, &mut Budget::new(10)).unwrap();
    assert!(rows.rows.is_empty() && session.requests.is_empty());
}

#[test]
fn a_walk_of_a_column_the_device_does_not_have_is_empty_not_an_error() {
    let mut session = MibSession::new(table_mib(&[10], 3));
    let rows = walk(&mut session, &[17], 100, 10).unwrap();
    assert!(rows.rows.is_empty());
}
