//! The table shapes the create of a personal channel has always accepted (VEZHA-29 S-RAW-12).
//!
//! `insert_notification_channel` of the backend asked `information_schema` which of `config_json` / `config`, `created_at`, `verified` and
//! `display_name` the table really has and built its `INSERT` from that (a `format!`-built statement: sixteen shapes of one table, eight of
//! them from before VEZHA-117's `display_name`). The baseline migration leaves the table with all of `config_json`, `created_at`,
//! `verified` and `display_name` (the one shape of every deployment this application started on), and the create of that shape is the typed
//! DSL of [`crate::schema::notification_channels`]; the other fifteen shapes are the legacy ones a deployment that came from the .NET
//! application may still have (a `config` JSONB column, no `verified`, ..). They are NOT handled by a string: each is a private `table!` of
//! the columns that shape has (the pattern of `access.rs` for `cluster_access_grants`: a legacy table is declared where it is read),
//! and the insert and the count of each shape are the typed DSL over its own declaration. The existing tests of the shapes
//! (`every_table_shape_the_insert_has_always_accepted_still_takes_a_channel` and the display-name twin) run unchanged.
//!
//! The shape is read with the typed `information_schema.columns` of [`crate::catalog`] (one statement; the old code asked four times).

// (the private declarations are named by the columns of the shape: `j` / `k` = `config_json` / `config`, then `c`, `v`, `d` or `_`)
#![allow(non_snake_case)]

use diesel::prelude::*;
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use time::OffsetDateTime;
use vezha_application::personal_channels::NewPersonalChannel;

use crate::catalog::columns;
use crate::error::RepoError;

/// Which of the optional columns the table has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Shape {
    pub(crate) config_json: bool,
    pub(crate) config: bool,
    pub(crate) created_at: bool,
    pub(crate) verified: bool,
    pub(crate) display_name: bool,
    /// The column of a CLUSTER's channel (S7b-1): the baseline has it, the shapes the old create accepted have not.
    pub(crate) kind: bool,
}

impl Shape {
    /// The shape the baseline migration leaves: the typed `notification_channels` declaration (the four columns AND `kind`: the table of
    /// the old test of the sixteenth shape has the four and not `kind`, and its create is `j_c_v_d` below).
    pub(crate) fn is_baseline(self) -> bool {
        self.config_json && self.created_at && self.verified && self.display_name && self.kind
    }
}

/// The columns of `notification_channels` that decide the shape (`public` schema, as the old probe asked).
pub(crate) async fn read_shape(conn: &mut AsyncPgConnection) -> Result<Shape, RepoError> {
    let present: Vec<String> = columns::table
        .filter(columns::table_schema.eq("public"))
        .filter(columns::table_name.eq("notification_channels"))
        .filter(columns::column_name.eq_any([
            "config_json",
            "config",
            "created_at",
            "verified",
            "display_name",
            "kind",
        ]))
        .select(columns::column_name)
        .load(conn)
        .await?;
    let has = |name: &str| present.iter().any(|column| column == name);
    Ok(Shape {
        config_json: has("config_json"),
        config: has("config"),
        created_at: has("created_at"),
        verified: has("verified"),
        display_name: has("display_name"),
        kind: has("kind"),
    })
}

/// One legacy declaration: the table is always `notification_channels`, the columns are those of the shape.
macro_rules! shape_table {
    ($name:ident { $($column:tt)* }) => {
        diesel::table! {
            #[sql_name = "notification_channels"]
            $name (id) {
                id -> Uuid,
                user_id -> Uuid,
                #[sql_name = "type"]
                type_ -> Text,
                $($column)*
            }
        }
    };
}

// config_json x created_at x verified x display_name (the baseline, all four, is the typed `schema::notification_channels`)
shape_table!(j_c_v_d {config_json -> Text, created_at -> Timestamptz, verified -> Bool, display_name -> Nullable<Text>,});
shape_table!(j_c_v_ {config_json -> Text, created_at -> Timestamptz, verified -> Bool,});
shape_table!(j_c__d {config_json -> Text, created_at -> Timestamptz, display_name -> Nullable<Text>,});
shape_table!(j_c___ {config_json -> Text, created_at -> Timestamptz,});
shape_table!(j__v_d {config_json -> Text, verified -> Bool, display_name -> Nullable<Text>,});
shape_table!(j__v__ {config_json -> Text, verified -> Bool,});
shape_table!(j____d {config_json -> Text, display_name -> Nullable<Text>,});
shape_table!(j_____ {config_json -> Text,});
shape_table!(k_c_v_d {config -> Jsonb, created_at -> Timestamptz, verified -> Bool, display_name -> Nullable<Text>,});
shape_table!(k_c_v_ {config -> Jsonb, created_at -> Timestamptz, verified -> Bool,});
shape_table!(k_c__d {config -> Jsonb, created_at -> Timestamptz, display_name -> Nullable<Text>,});
shape_table!(k_c___ {config -> Jsonb, created_at -> Timestamptz,});
shape_table!(k__v_d {config -> Jsonb, verified -> Bool, display_name -> Nullable<Text>,});
shape_table!(k__v__ {config -> Jsonb, verified -> Bool,});
shape_table!(k____d {config -> Jsonb, display_name -> Nullable<Text>,});
shape_table!(k_____ {config -> Jsonb,});

/// The create unit of one shape: the count (Email only, `verified = false` only when the table has the column: a table without it has no
/// verified channels, so every Email channel counts) and the insert. `$verified_filter` is the count's extra filter, `$extra` the columns
/// beyond `(id, user_id, type, config)`.
macro_rules! create_in {
    ($tx:expr, $channel:expr, $cap:expr, $table:ident, $config:ident, $config_value:expr,
     count: $count:expr, extra: [$($extra:expr),*]) => {{
        let channel: &NewPersonalChannel = $channel;
        if channel.channel_type == "Email" {
            let count: i64 = $count.get_result($tx).await?;
            if count >= $cap {
                return Ok(false);
            }
        }
        diesel::insert_into($table::table)
            .values((
                $table::id.eq(channel.id),
                $table::user_id.eq(channel.user_id),
                $table::type_.eq(&channel.channel_type),
                $table::$config.eq($config_value),
                $($extra),*
            ))
            .execute($tx)
            .await?;
        Ok(true)
    }};
}

/// The config text as a JSON value (the old `($4::text)::jsonb`: a text that is not JSON is refused, here before the statement).
fn json(text: &str) -> Result<serde_json::Value, RepoError> {
    serde_json::from_str(text)
        .map_err(|_| RepoError::Internal("the channel configuration is not JSON".into()))
}

/// Creates the channel in a table of the given legacy `shape`, inside the caller's transaction (the lock is the caller's). `Ok(false)` is the
/// cap: nothing was stored.
pub(crate) async fn create_legacy(
    tx: &mut AsyncPgConnection,
    channel: &NewPersonalChannel,
    cap: i64,
    created_at: OffsetDateTime,
    shape: Shape,
) -> Result<bool, RepoError> {
    let name = channel.display_name.as_deref();
    let text = channel.config_json.as_str();
    match (
        shape.config_json,
        shape.config,
        shape.created_at,
        shape.verified,
        shape.display_name,
    ) {
        // `config_json` wins when a table has both (the old probe asked for it first)
        (true, _, true, true, false) => create_in!(tx, channel, cap, j_c_v_, config_json, text,
            count: j_c_v_::table.filter(j_c_v_::user_id.eq(channel.user_id)).filter(j_c_v_::type_.eq("Email")).filter(j_c_v_::verified.eq(false)).count(),
            extra: [j_c_v_::created_at.eq(created_at), j_c_v_::verified.eq(false)]),
        (true, _, true, false, true) => create_in!(tx, channel, cap, j_c__d, config_json, text,
            count: j_c__d::table.filter(j_c__d::user_id.eq(channel.user_id)).filter(j_c__d::type_.eq("Email")).count(),
            extra: [j_c__d::created_at.eq(created_at), j_c__d::display_name.eq(name)]),
        (true, _, true, false, false) => create_in!(tx, channel, cap, j_c___, config_json, text,
            count: j_c___::table.filter(j_c___::user_id.eq(channel.user_id)).filter(j_c___::type_.eq("Email")).count(),
            extra: [j_c___::created_at.eq(created_at)]),
        (true, _, false, true, true) => create_in!(tx, channel, cap, j__v_d, config_json, text,
            count: j__v_d::table.filter(j__v_d::user_id.eq(channel.user_id)).filter(j__v_d::type_.eq("Email")).filter(j__v_d::verified.eq(false)).count(),
            extra: [j__v_d::verified.eq(false), j__v_d::display_name.eq(name)]),
        (true, _, false, true, false) => create_in!(tx, channel, cap, j__v__, config_json, text,
            count: j__v__::table.filter(j__v__::user_id.eq(channel.user_id)).filter(j__v__::type_.eq("Email")).filter(j__v__::verified.eq(false)).count(),
            extra: [j__v__::verified.eq(false)]),
        (true, _, false, false, true) => create_in!(tx, channel, cap, j____d, config_json, text,
            count: j____d::table.filter(j____d::user_id.eq(channel.user_id)).filter(j____d::type_.eq("Email")).count(),
            extra: [j____d::display_name.eq(name)]),
        (true, _, false, false, false) => create_in!(tx, channel, cap, j_____, config_json, text,
            count: j_____::table.filter(j_____::user_id.eq(channel.user_id)).filter(j_____::type_.eq("Email")).count(),
            extra: []),
        (false, true, true, true, true) => {
            let value = json(text)?;
            create_in!(tx, channel, cap, k_c_v_d, config, value,
                count: k_c_v_d::table.filter(k_c_v_d::user_id.eq(channel.user_id)).filter(k_c_v_d::type_.eq("Email")).filter(k_c_v_d::verified.eq(false)).count(),
                extra: [k_c_v_d::created_at.eq(created_at), k_c_v_d::verified.eq(false), k_c_v_d::display_name.eq(name)])
        }
        (false, true, true, true, false) => {
            let value = json(text)?;
            create_in!(tx, channel, cap, k_c_v_, config, value,
                count: k_c_v_::table.filter(k_c_v_::user_id.eq(channel.user_id)).filter(k_c_v_::type_.eq("Email")).filter(k_c_v_::verified.eq(false)).count(),
                extra: [k_c_v_::created_at.eq(created_at), k_c_v_::verified.eq(false)])
        }
        (false, true, true, false, true) => {
            let value = json(text)?;
            create_in!(tx, channel, cap, k_c__d, config, value,
                count: k_c__d::table.filter(k_c__d::user_id.eq(channel.user_id)).filter(k_c__d::type_.eq("Email")).count(),
                extra: [k_c__d::created_at.eq(created_at), k_c__d::display_name.eq(name)])
        }
        (false, true, true, false, false) => {
            let value = json(text)?;
            create_in!(tx, channel, cap, k_c___, config, value,
                count: k_c___::table.filter(k_c___::user_id.eq(channel.user_id)).filter(k_c___::type_.eq("Email")).count(),
                extra: [k_c___::created_at.eq(created_at)])
        }
        (false, true, false, true, true) => {
            let value = json(text)?;
            create_in!(tx, channel, cap, k__v_d, config, value,
                count: k__v_d::table.filter(k__v_d::user_id.eq(channel.user_id)).filter(k__v_d::type_.eq("Email")).filter(k__v_d::verified.eq(false)).count(),
                extra: [k__v_d::verified.eq(false), k__v_d::display_name.eq(name)])
        }
        (false, true, false, true, false) => {
            let value = json(text)?;
            create_in!(tx, channel, cap, k__v__, config, value,
                count: k__v__::table.filter(k__v__::user_id.eq(channel.user_id)).filter(k__v__::type_.eq("Email")).filter(k__v__::verified.eq(false)).count(),
                extra: [k__v__::verified.eq(false)])
        }
        (false, true, false, false, true) => {
            let value = json(text)?;
            create_in!(tx, channel, cap, k____d, config, value,
                count: k____d::table.filter(k____d::user_id.eq(channel.user_id)).filter(k____d::type_.eq("Email")).count(),
                extra: [k____d::display_name.eq(name)])
        }
        (false, true, false, false, false) => {
            let value = json(text)?;
            create_in!(tx, channel, cap, k_____, config, value,
                count: k_____::table.filter(k_____::user_id.eq(channel.user_id)).filter(k_____::type_.eq("Email")).count(),
                extra: [])
        }
        // the four columns and no `kind` (a table older than the cluster channels: the baseline shape is the same four WITH `kind`)
        (true, _, true, true, true) => create_in!(tx, channel, cap, j_c_v_d, config_json, text,
            count: j_c_v_d::table.filter(j_c_v_d::user_id.eq(channel.user_id)).filter(j_c_v_d::type_.eq("Email")).filter(j_c_v_d::verified.eq(false)).count(),
            extra: [j_c_v_d::created_at.eq(created_at), j_c_v_d::verified.eq(false), j_c_v_d::display_name.eq(name)]),
        // a table with neither config column is answered before the transaction (`ChannelInsert::ConfigColumnMissing`)
        (false, false, ..) => Err(RepoError::Internal(
            "notification_channels table is missing config/config_json column".into(),
        )),
    }
}
