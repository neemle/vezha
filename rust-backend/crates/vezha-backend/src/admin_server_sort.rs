//! The sort of `GET /api/platform-admin/servers` (VEZHA-1): `sort=customer|cluster|name` and
//! `order=asc|desc`.
//!
//! The two query values are never spliced into SQL. [`AdminServerSort::parse`] turns them into a
//! pair of enums (anything else is the 400 `codes::ERR_ADMIN_SERVER_SORT_INVALID`, whose text
//! names the parameter and never echoes the value), and [`AdminServerSort::order_by_sql`] maps
//! the pair to one of six fixed `ORDER BY` clauses. The tests check them against
//! [`AdminServerSort::compare`] (test-only since VEZHA-33 D3 removed the in-memory store that
//! sorted with it), which is the same order: the same primary key, then the same tie breakers.
//!
//! * `customer` is the owner of the server's cluster, by e-mail (the only name of a customer the
//!   row carries, `ownerEmail`); `cluster` is the cluster's name; `name` is the name the table
//!   SHOWS in its first column, `alias ?? name` (`COALESCE(s.alias, s.name)`; VEZHA-1 TL review
//!   F9: it used to order by `s.name` while the column displayed the alias, so an aliased server
//!   sat out of order).
//! * Ties are broken by the displayed name (for `customer` and `cluster`), then the server name
//!   and then the server id (ascending whatever the direction), so two requests for the same
//!   data and the same sort give the same list, which a table that re-sorts on a click needs.
//!   With neither parameter the order is `name` ascending (for a server with no alias that is
//!   the order the route always had; the id only breaks ties of equal names).
//! * Text compares as the database compares it (`ORDER BY` of the column); the test comparator
//!   compares bytes.

#[cfg(test)]
use std::cmp::Ordering;

#[cfg(test)]
use crate::AdminServerRow;
use crate::{ApiError, codes};

/// What the list is sorted by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum SortKey {
    Customer,
    Cluster,
    #[default]
    Name,
}

/// The direction of the primary key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum SortOrder {
    #[default]
    Asc,
    Desc,
}

/// A validated sort of the admin servers list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct AdminServerSort {
    pub(crate) key: SortKey,
    pub(crate) order: SortOrder,
}

impl AdminServerSort {
    /// Reads the two query values. `None` (the parameter absent) is the default; any value that
    /// is not exactly one of the whitelist (an empty one included) is the 400.
    pub(crate) fn parse(sort: Option<&str>, order: Option<&str>) -> Result<Self, ApiError> {
        let key = match sort {
            None => SortKey::default(),
            Some("customer") => SortKey::Customer,
            Some("cluster") => SortKey::Cluster,
            Some("name") => SortKey::Name,
            Some(_) => {
                return Err(ApiError::bad_request(
                    codes::ERR_ADMIN_SERVER_SORT_INVALID,
                    "invalid sort parameter: use customer, cluster or name",
                ));
            }
        };
        let order = match order {
            None => SortOrder::default(),
            Some("asc") => SortOrder::Asc,
            Some("desc") => SortOrder::Desc,
            Some(_) => {
                return Err(ApiError::bad_request(
                    codes::ERR_ADMIN_SERVER_SORT_INVALID,
                    "invalid order parameter: use asc or desc",
                ));
            }
        };
        Ok(Self { key, order })
    }

    /// The `ORDER BY` clause (without the keyword's own whitespace handling: it starts with
    /// `ORDER BY`) of this sort, for a statement that selects `servers s`, `clusters c` and the
    /// owner `app_users u`. One of six constants: nothing the caller sent is part of it.
    pub(crate) fn order_by_sql(self) -> &'static str {
        match (self.key, self.order) {
            (SortKey::Name, SortOrder::Asc) => {
                "ORDER BY COALESCE(s.alias, s.name) ASC, s.name ASC, s.id ASC"
            }
            (SortKey::Name, SortOrder::Desc) => {
                "ORDER BY COALESCE(s.alias, s.name) DESC, s.name ASC, s.id ASC"
            }
            (SortKey::Customer, SortOrder::Asc) => {
                "ORDER BY u.email ASC, COALESCE(s.alias, s.name) ASC, s.name ASC, s.id ASC"
            }
            (SortKey::Customer, SortOrder::Desc) => {
                "ORDER BY u.email DESC, COALESCE(s.alias, s.name) ASC, s.name ASC, s.id ASC"
            }
            (SortKey::Cluster, SortOrder::Asc) => {
                "ORDER BY c.name ASC, COALESCE(s.alias, s.name) ASC, s.name ASC, s.id ASC"
            }
            (SortKey::Cluster, SortOrder::Desc) => {
                "ORDER BY c.name DESC, COALESCE(s.alias, s.name) ASC, s.name ASC, s.id ASC"
            }
        }
    }

    /// The same order as a comparator. The in-memory store that used it is gone (VEZHA-33 D3); the
    /// tests keep it as the reference the six `ORDER BY` clauses are checked against.
    #[cfg(test)]
    pub(crate) fn compare(self, a: &AdminServerRow, b: &AdminServerRow) -> Ordering {
        let primary = match self.key {
            SortKey::Name => display_name(a).cmp(display_name(b)),
            SortKey::Customer => a.owner_email.cmp(&b.owner_email),
            SortKey::Cluster => a.cluster_name.cmp(&b.cluster_name),
        };
        let primary = match self.order {
            SortOrder::Asc => primary,
            SortOrder::Desc => primary.reverse(),
        };
        // tie breakers, ascending whatever the direction: the displayed name (for the two other
        // keys; for `name` it is the primary key), the server name, the id
        let displayed = match self.key {
            SortKey::Name => Ordering::Equal,
            _ => display_name(a).cmp(display_name(b)),
        };
        primary
            .then(displayed)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.id.cmp(&b.id))
    }
}

/// The name the table shows in its first column, `alias ?? name` (VEZHA-1 TL review F9): what
/// `sort=name` orders by, `COALESCE(s.alias, s.name)` in the SQL.
#[cfg(test)]
fn display_name(row: &AdminServerRow) -> &str {
    row.alias.as_deref().unwrap_or(&row.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str, name: &str, cluster: &str, owner: &str) -> AdminServerRow {
        AdminServerRow {
            id: id.to_string(),
            name: name.to_string(),
            alias: None,
            hostname: None,
            os: None,
            cluster_id: String::new(),
            cluster_name: cluster.to_string(),
            owner_id: String::new(),
            owner_email: owner.to_string(),
            platform_paused: false,
            ip_stick_mode: true,
            ingest_mode: "Active".to_string(),
            active_license_level: None,
            active_license_id: None,
            license_days_remaining: None,
            active_ssh_session: false,
            active_vnc_session: false,
            pinned_ip: None,
            ip_mismatch_ignored: false,
            created_at: String::new(),
        }
    }

    fn sorted(sort: AdminServerSort, rows: &[AdminServerRow]) -> Vec<String> {
        let mut rows: Vec<&AdminServerRow> = rows.iter().collect();
        rows.sort_by(|a, b| sort.compare(a, b));
        rows.iter().map(|r| r.id.clone()).collect()
    }

    fn sample() -> Vec<AdminServerRow> {
        vec![
            row("4", "delta", "north", "b@x.test"),
            row("1", "alpha", "south", "c@x.test"),
            row("3", "charlie", "north", "a@x.test"),
            row("2", "bravo", "south", "a@x.test"),
            // the same name as "bravo": the id decides
            row("0", "bravo", "east", "b@x.test"),
        ]
    }

    fn parsed(sort: Option<&str>, order: Option<&str>) -> AdminServerSort {
        AdminServerSort::parse(sort, order).expect("valid")
    }

    #[test]
    fn the_default_is_the_server_name_ascending_with_the_id_for_ties() {
        let default = AdminServerSort::default();
        assert_eq!(default, parsed(None, None));
        assert_eq!(default, parsed(Some("name"), Some("asc")));
        assert_eq!(sorted(default, &sample()), ["1", "0", "2", "3", "4"]);
        assert_eq!(
            default.order_by_sql(),
            "ORDER BY COALESCE(s.alias, s.name) ASC, s.name ASC, s.id ASC"
        );
    }

    fn aliased(id: &str, name: &str, alias: Option<&str>) -> AdminServerRow {
        let mut r = row(id, name, "north", "a@x.test");
        r.alias = alias.map(str::to_string);
        r
    }

    /// F9: the first column shows `alias ?? name`, so `sort=name` orders by that: a server whose
    /// alias sorts before its name sits where the table shows it, and the name still breaks ties.
    #[test]
    fn sort_by_name_orders_by_the_displayed_alias_or_name() {
        let rows = vec![
            // shown as "alpha" although its name is "zulu"
            aliased("1", "zulu", Some("alpha")),
            // shown as "bravo" (no alias)
            aliased("2", "bravo", None),
            // shown as "charlie" although its name is "alpha"
            aliased("3", "alpha", Some("charlie")),
            // shown as "bravo" too: a tie of the displayed name, the server name decides ("aaa")
            aliased("4", "aaa", Some("bravo")),
        ];
        assert_eq!(
            sorted(parsed(Some("name"), Some("asc")), &rows),
            ["1", "4", "2", "3"]
        );
        assert_eq!(sorted(parsed(None, None), &rows), ["1", "4", "2", "3"]);
        // descending: the primary key flips, the tie breakers stay ascending
        assert_eq!(
            sorted(parsed(Some("name"), Some("desc")), &rows),
            ["3", "4", "2", "1"]
        );
        // an empty alias is shown (as empty): `COALESCE` and `??` agree, it sorts first
        let with_empty = vec![aliased("1", "bravo", None), aliased("2", "zulu", Some(""))];
        assert_eq!(sorted(parsed(None, None), &with_empty), ["2", "1"]);
        // within one customer / cluster the servers come in displayed order too
        let one_cluster = vec![
            aliased("1", "zulu", Some("alpha")),
            aliased("2", "bravo", None),
        ];
        for key in ["customer", "cluster"] {
            assert_eq!(
                sorted(parsed(Some(key), None), &one_cluster),
                ["1", "2"],
                "{key}"
            );
        }
    }

    /// The SQL constants name the displayed name wherever the comparator does.
    #[test]
    fn the_sql_orders_by_the_displayed_name_too() {
        for key in ["name", "customer", "cluster"] {
            for order in ["asc", "desc"] {
                let sql = parsed(Some(key), Some(order)).order_by_sql();
                assert!(sql.contains("COALESCE(s.alias, s.name)"), "{sql}");
            }
        }
        assert_eq!(
            parsed(Some("name"), Some("desc")).order_by_sql(),
            "ORDER BY COALESCE(s.alias, s.name) DESC, s.name ASC, s.id ASC"
        );
    }

    #[test]
    fn each_key_and_direction_has_its_own_order() {
        let rows = sample();
        let cases: [(&str, &str, [&str; 5]); 6] = [
            ("name", "desc", ["4", "3", "0", "2", "1"]),
            ("customer", "asc", ["2", "3", "0", "4", "1"]),
            ("customer", "desc", ["1", "0", "4", "2", "3"]),
            ("cluster", "asc", ["0", "3", "4", "1", "2"]),
            ("cluster", "desc", ["1", "2", "3", "4", "0"]),
            ("name", "asc", ["1", "0", "2", "3", "4"]),
        ];
        for (sort, order, want) in cases {
            assert_eq!(
                sorted(parsed(Some(sort), Some(order)), &rows),
                want,
                "{sort} {order}"
            );
        }
    }

    #[test]
    fn a_missing_direction_is_ascending_and_a_missing_key_is_the_name() {
        assert_eq!(
            parsed(Some("cluster"), None),
            parsed(Some("cluster"), Some("asc"))
        );
        assert_eq!(
            parsed(None, Some("desc")),
            parsed(Some("name"), Some("desc"))
        );
    }

    #[test]
    fn nothing_but_the_whitelist_is_accepted() {
        for bad in [
            "",
            " ",
            "Customer",
            "CLUSTER",
            "name ",
            " name",
            "owner",
            "id",
            "customer,name",
            "name;DROP TABLE servers",
            "name asc",
            "name--",
            "1",
            "s.name",
        ] {
            let err = AdminServerSort::parse(Some(bad), None).expect_err(bad);
            assert_eq!(err.code, codes::ERR_ADMIN_SERVER_SORT_INVALID, "{bad:?}");
            assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
            assert!(err.message.contains("sort"), "{}", err.message);
            // the text is one fixed text: whatever was sent, nothing of it is in the answer
            assert_eq!(
                err.message, "invalid sort parameter: use customer, cluster or name",
                "{bad:?}"
            );
            let err = AdminServerSort::parse(None, Some(bad)).expect_err(bad);
            assert_eq!(err.code, codes::ERR_ADMIN_SERVER_SORT_INVALID, "{bad:?}");
            assert_eq!(
                err.message, "invalid order parameter: use asc or desc",
                "{bad:?}"
            );
        }
        // a bad sort is reported before a bad order
        let err = AdminServerSort::parse(Some("x"), Some("y")).unwrap_err();
        assert!(err.message.contains("sort"));
        assert!(AdminServerSort::parse(Some("name"), Some("ASC")).is_err());
    }

    #[test]
    fn the_sql_is_one_of_six_constants_and_agrees_with_the_enums() {
        let mut seen = Vec::new();
        for key in [SortKey::Customer, SortKey::Cluster, SortKey::Name] {
            for order in [SortOrder::Asc, SortOrder::Desc] {
                let sql = AdminServerSort { key, order }.order_by_sql();
                assert!(sql.starts_with("ORDER BY "), "{sql}");
                assert!(
                    sql.ends_with(", s.id ASC"),
                    "the id is the last tie breaker: {sql}"
                );
                let primary = match key {
                    SortKey::Customer => "u.email",
                    SortKey::Cluster => "c.name",
                    SortKey::Name => "COALESCE(s.alias, s.name)",
                };
                let dir = match order {
                    SortOrder::Asc => "ASC",
                    SortOrder::Desc => "DESC",
                };
                assert!(
                    sql.starts_with(&format!("ORDER BY {primary} {dir}")),
                    "{sql}"
                );
                seen.push(sql);
            }
        }
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), 6);
    }
}
