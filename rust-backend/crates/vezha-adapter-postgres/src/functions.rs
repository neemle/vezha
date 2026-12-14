//! The typed function library of the Postgres adapter (VEZHA-29 S-RAW-2): a `define_sql_function!` binding for every
//! PostgreSQL built-in that the statements of the raw-SQL removal program call, and typed infix operators for the two
//! that diesel has no method for. A declared function is a Rust signature: the name is fixed here, the arguments are
//! bound parameters or column expressions of a type the compiler checks, and the type of the result is the type the
//! caller reads. No string reaches the store (owner decision 2026-12-13, D7 of `RAW-SQL-REMOVAL-PLAN.md`).
//!
//! | function | arguments | result | used for |
//! |---|---|---|---|
//! | [`pg_advisory_xact_lock`] | `bigint` | `void` | a transaction-scoped lock, blocking (`licences`, `notifications`, `mcp`, `enrolment`, the start-up) |
//! | [`pg_try_advisory_xact_lock`] | `bigint` | `bool` | the same, never waiting (the evaluator's per-cluster lock) |
//! | [`pg_advisory_lock`], [`pg_try_advisory_lock`], [`pg_advisory_unlock`] | `bigint` | `void`, `bool`, `bool` | a SESSION lock: it lives on ONE checked-out connection until unlocked or until the connection ends |
//! | [`hashtextextended`] | `text, bigint` | `bigint` | the 64-bit key of a lock name (`hashtextextended('vezha:x:' || id, 0)`) |
//! | [`hashtext`] | `text` | `integer` | the 32-bit key (the dead partition stack); `.cast::<BigInt>()` makes it a lock key |
//! | [`set_config`], [`current_setting`], [`current_setting_missing_ok`] | `text, text or NULL, bool`; `text`; `text, bool` | `text`; `text`; `text` or NULL | the per-transaction timeouts, the migrator's session limits and their RESET (a NULL value), and a read of a setting |
//! | [`pg_backend_pid`], [`now`] | | `integer`; `timestamptz` | the migrator's direct-connection probe; the database's clock (channels, the incident reads) |
//! | [`split_part`], [`translate`], [`chr`], [`lower_text`] | `text, text, integer`; `text, text, text`; `integer`; `text or NULL` | `text`; `text`; `text`; `text` or NULL | the incident key and judge reads (`lower_text` is SQL `lower`) |
//! | [`to_regclass`] | `text` | `oid` or NULL | does a relation exist; `pg_class.oid = to_regclass(name)` |
//! | [`gen_random_uuid`] | | `uuid` | the server-side id of an inserted row |
//! | [`pg_input_is_valid`] | `text or NULL, text` | `bool` or NULL | is a text a valid `jsonb` (the incident metadata is free text) |
//! | [`nullif`], [`greatest`], [`least`] | `T or NULL, T`; `T, T` | `T or NULL`; `T`; `T` | the usual |
//! | [`coalesce`], [`coalesce_nullable`], [`coalesce3`] | `T or NULL, T`; `T or NULL, T or NULL`; `T or NULL, T or NULL, T` | `T`; `T or NULL`; `T` | `COALESCE(..)` (VEZHA-29 S-RAW-2b, QA finding QF-1): three Rust names of one SQL name, the nullability of the result is that of the last argument |
//! | [`left`], [`char_length`] | `text, integer`; `text` | `text`; `integer` | the audit action prefix, the code length |
//! | [`jsonb_typeof`] | `jsonb or NULL` | `text` or NULL | `'object'`, `'string'`, .. |
//! | [`date_trunc`] (3 arguments), [`date_bin`] | `text, timestamptz, text`; `interval, timestamptz, timestamptz` | `timestamptz` | day buckets in a time zone, the metrics' coarse buckets |
//! | [`pg_database_size`], [`pg_total_relation_size`] | `text`; `oid or NULL` | `bigint` | the storage report |
//!
//! The rule for NULL: a STRICT function (most of them: a NULL argument gives NULL) takes the SQL type of its argument as it is
//! and, where the real use passes a nullable column, declares `Nullable` for the argument and the result
//! (`pg_input_is_valid`, `jsonb_typeof`, `nullif`, `to_regclass`, `pg_total_relation_size`); the others take the plain type and a
//! nullable operand is made plain by the caller (`assume_not_null`, `coalesce`). A function that can return NULL on its own
//! (`nullif`, `to_regclass`, `current_setting(.., true)`) says so in its result.
//!
//! Not here, by design: the migration-defined functions and views (`vezha_*`), each declared by the slice whose migration creates
//! it; the VARIADIC and overloaded forms diesel cannot name (`GREATEST(a, b, c)`: the two-argument form is declared;
//! `make_interval(secs => ..)`: a bound `PgInterval` replaces it); and the operators diesel already has (`||`, `->>`, `@>`,
//! `?` and `-` of jsonb, `@>` of arrays: `PgJsonbExpressionMethods`, `ArrayExpressionMethods`).
//!
//! `tests/functions_types.rs` (plain) pins each signature and `tests/functions_db.rs` (database tier) runs each against a
//! real server, so a renamed function, a changed argument type or a wrong result type is red.

use diesel::expression::{AsExpression, Expression};
use diesel::pg::Pg;
use diesel::sql_types::{
    BigInt, Bool, Integer, Interval, Jsonb, Nullable, Oid, SingleValue, SqlType, Text, Timestamptz,
    Uuid,
};

/// The SQL type `void`, the result of the functions that return nothing (`pg_advisory_xact_lock`). A `void` travels as an
/// empty value that is not NULL; the type needs no look-up of its oid. A statement that has nothing to read from it uses
/// `.execute(..)`; one that wants the row (to know the function ran) reads it as [`Returned`].
#[derive(
    Debug, Clone, Copy, Default, diesel::query_builder::QueryId, diesel::sql_types::SqlType,
)]
#[diesel(postgres_type(oid = 2278, array_oid = 0))]
pub struct Void;

/// What a `void` is read as: nothing, but a row (`get_result::<Returned>(..)`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, diesel::deserialize::FromSqlRow)]
#[diesel(sql_type = Void)]
pub struct Returned;

impl diesel::deserialize::FromSql<Void, Pg> for Returned {
    fn from_sql(_: diesel::pg::PgValue<'_>) -> diesel::deserialize::Result<Self> {
        Ok(Self)
    }
}

diesel::define_sql_function! {
    /// `pg_advisory_lock(key)`: a SESSION-level advisory lock; waits for it; held by the connection until
    /// [`pg_advisory_unlock`] or the end of the connection.
    fn pg_advisory_lock(key: BigInt) -> Void;
}

diesel::define_sql_function! {
    /// `pg_try_advisory_lock(key)`: a SESSION-level lock that is taken at once or refused (`false`).
    fn pg_try_advisory_lock(key: BigInt) -> Bool;
}

diesel::define_sql_function! {
    /// `pg_advisory_unlock(key)`: releases one session-level hold; `false` when this session did not hold it.
    fn pg_advisory_unlock(key: BigInt) -> Bool;
}

diesel::define_sql_function! {
    /// `pg_advisory_xact_lock(key)`: a transaction-level lock; waits; released at COMMIT or ROLLBACK (never explicitly).
    fn pg_advisory_xact_lock(key: BigInt) -> Void;
}

diesel::define_sql_function! {
    /// `pg_try_advisory_xact_lock(key)`: a transaction-level lock taken at once or refused (`false`).
    fn pg_try_advisory_xact_lock(key: BigInt) -> Bool;
}

diesel::define_sql_function! {
    /// `hashtextextended(value, seed)`: the 64-bit hash of a text, the usual lock key (`seed` 0).
    fn hashtextextended(value: Text, seed: BigInt) -> BigInt;
}

diesel::define_sql_function! {
    /// `hashtext(value)`: the 32-bit hash of a text; as a lock key it needs `.cast::<BigInt>()`.
    fn hashtext(value: Text) -> Integer;
}

diesel::define_sql_function! {
    /// `set_config(name, value, is_local)`: sets a run-time parameter and answers its new value, as text. With `is_local = true` the
    /// setting ends with the transaction (the per-transaction bounds of [`crate::tx`]); with `false` it lasts for the session (the
    /// migrator's run). A NULL `value` RESETs the parameter to the session's default. The function is not STRICT and the server answers
    /// the parameter's text after the change, never NULL (`set_config_by_name`), which is why the result is a plain `Text` and the VALUE
    /// is a `Nullable<Text>` (a `String` or a `&str` binds to it as well as an `Option`). ONE declaration for the SQL name (VEZHA-29
    /// S-RAW-0f): the transaction helper's text-only form and the migrator's NULL-taking form were two before the merge.
    fn set_config(name: Text, value: Nullable<Text>, is_local: Bool) -> Text;
}

diesel::define_sql_function! {
    /// `pg_backend_pid()`: the process id of the server backend the statement runs in (the migrator's direct-connection probe).
    fn pg_backend_pid() -> Integer;
}

diesel::define_sql_function! {
    /// `now()`: the database's clock, as a `timestamptz` (the start of the transaction; of the statement outside one).
    fn now() -> Timestamptz;
}

diesel::define_sql_function! {
    /// `split_part(string, delimiter, position)`: the field of the key (`1` the kind, `2` the id, `3` the dimension; `''` past the end).
    fn split_part(string: Text, delimiter: Text, position: Integer) -> Text;
}

diesel::define_sql_function! {
    /// `translate(string, from, to)`: with an empty `to` it deletes the characters of `from`.
    fn translate(string: Text, from: Text, to: Text) -> Text;
}

diesel::define_sql_function! {
    /// `chr(code)`: the character of a code point (92 is the backslash).
    fn chr(code: Integer) -> Text;
}

diesel::define_sql_function! {
    /// `lower(text)` (the PostgreSQL module's `lower` of diesel is the range function, so the text one has another Rust name).
    #[sql_name = "lower"]
    fn lower_text(string: Nullable<Text>) -> Nullable<Text>;
}

diesel::define_sql_function! {
    /// `current_setting(name)`: the value of a setting; an unknown name is an ERROR (see
    /// [`current_setting_missing_ok`]).
    fn current_setting(name: Text) -> Text;
}

diesel::define_sql_function! {
    /// `current_setting(name, true)` with the flag as an argument: an unknown name gives NULL instead of an error. **After a
    /// transaction-local `set_config` of a CUSTOM name has ended, the same session answers the EMPTY STRING, not NULL** (the
    /// placeholder stays, and a pooled connection keeps it): a reader of a custom setting treats `''` as unset too (VEZHA-29
    /// S-RAW-2b, QA finding QF-4). Built-in names are unaffected. The functions of this file need PostgreSQL 16 (`pg_input_is_valid`).
    #[sql_name = "current_setting"]
    fn current_setting_missing_ok(name: Text, missing_ok: Bool) -> Nullable<Text>;
}

diesel::define_sql_function! {
    /// `to_regclass(name)`: the oid of a relation (a table, a view, an index) by its possibly schema-qualified name, or
    /// NULL when there is none. The server's type is `regclass`; it travels as an `oid`.
    fn to_regclass(name: Text) -> Nullable<Oid>;
}

diesel::define_sql_function! {
    /// `gen_random_uuid()`: a random version-4 uuid made by the server.
    fn gen_random_uuid() -> Uuid;
}

diesel::define_sql_function! {
    /// `pg_input_is_valid(value, type_name)`: whether a text is a valid input of the type (PostgreSQL 16 and later);
    /// NULL for a NULL value.
    fn pg_input_is_valid(value: Nullable<Text>, type_name: Text) -> Nullable<Bool>;
}

diesel::define_sql_function! {
    /// `nullif(value, sentinel)`: NULL when the two are equal, `value` otherwise.
    fn nullif<ST: SqlType + SingleValue>(value: Nullable<ST>, sentinel: ST) -> Nullable<ST>;
}

// ---- COALESCE (VEZHA-29 S-RAW-2b: the QA finding QF-1 of S-RAW-2) ----
//
// diesel 2.4 has no `coalesce` and about 60 production statements use `COALESCE(..)`. One SQL name, three declarations, because the
// result's nullability is a property of the LAST argument: a plain last argument makes the result plain (`coalesce`, `coalesce3`), a
// nullable one leaves it nullable (`coalesce_nullable`). A NOT NULL column goes in as the fallback as it is, and as the first argument
// through `.nullable()` (diesel does not lift an expression by itself). Where "absent" is NOT the default (a gate), do not coalesce: read
// the `Option` and decide.

diesel::define_sql_function! {
    /// `COALESCE(value, fallback)` with a plain fallback: the plain type (`COALESCE(s.platform_paused, FALSE)`).
    #[sql_name = "coalesce"]
    fn coalesce<ST: SqlType + SingleValue>(value: Nullable<ST>, fallback: ST) -> ST;
}

diesel::define_sql_function! {
    /// `COALESCE(value, fallback)` with a nullable fallback: the result is nullable (`COALESCE(a, b)` of two nullable columns).
    #[sql_name = "coalesce"]
    fn coalesce_nullable<ST: SqlType + SingleValue>(
        value: Nullable<ST>,
        fallback: Nullable<ST>,
    ) -> Nullable<ST>;
}

diesel::define_sql_function! {
    /// `COALESCE(first, second, fallback)` with a plain fallback (`COALESCE(last_notified_at, started_at, created_at)`): the plain type.
    #[sql_name = "coalesce"]
    fn coalesce3<ST: SqlType + SingleValue>(
        first: Nullable<ST>,
        second: Nullable<ST>,
        fallback: ST,
    ) -> ST;
}

diesel::define_sql_function! {
    /// `greatest(a, b)`: the larger of two (the SQL function takes any number of arguments; two are declared).
    fn greatest<ST: SqlType + SingleValue>(a: ST, b: ST) -> ST;
}

diesel::define_sql_function! {
    /// `least(a, b)`: the smaller of two (see [`greatest`]).
    fn least<ST: SqlType + SingleValue>(a: ST, b: ST) -> ST;
}

diesel::define_sql_function! {
    /// `left(value, n)`: the first `n` characters.
    fn left(value: Text, n: Integer) -> Text;
}

diesel::define_sql_function! {
    /// `char_length(value)`: the number of characters (`length` counts the same for text).
    fn char_length(value: Text) -> Integer;
}

diesel::define_sql_function! {
    /// `jsonb_typeof(value)`: `'object'`, `'array'`, `'string'`, `'number'`, `'boolean'` or `'null'`; NULL for a NULL value.
    fn jsonb_typeof(value: Nullable<Jsonb>) -> Nullable<Text>;
}

diesel::define_sql_function! {
    /// `date_trunc(field, value, zone)`: the start of the `field` (`'day'`, `'hour'`, ..) of an instant as seen in the time
    /// zone `zone` (PostgreSQL 12 and later).
    fn date_trunc(field: Text, value: Timestamptz, zone: Text) -> Timestamptz;
}

diesel::define_sql_function! {
    /// `date_bin(stride, source, origin)`: the start of the `stride`-wide bin of `source`, bins counted from `origin`
    /// (PostgreSQL 14 and later).
    fn date_bin(stride: Interval, source: Timestamptz, origin: Timestamptz) -> Timestamptz;
}

diesel::define_sql_function! {
    /// `pg_database_size(name)`: the disk space of a database, in bytes.
    fn pg_database_size(name: Text) -> BigInt;
}

diesel::define_sql_function! {
    /// `pg_total_relation_size(relation)`: the disk space of a relation with its indexes and its TOAST table, in bytes;
    /// the relation is an oid (`to_regclass(..)` or `pg_class::oid`); NULL for NULL.
    fn pg_total_relation_size(relation: Nullable<Oid>) -> Nullable<BigInt>;
}

diesel::infix_operator!(RegexMatch, " ~ ", backend: Pg);
diesel::infix_operator!(RegexNotMatch, " !~ ", backend: Pg);
diesel::infix_operator!(RegexMatchInsensitive, " ~* ", backend: Pg);
diesel::infix_operator!(RegexNotMatchInsensitive, " !~* ", backend: Pg);

/// The SQL types a regular-expression operator takes on the left: `text` and a nullable `text`.
pub trait TextOrNullableText: SqlType {}
impl TextOrNullableText for Text {}
impl TextOrNullableText for Nullable<Text> {}

/// The POSIX regular-expression operators (`~`, `!~`, `~*`, `!~*`) as methods of a text expression. The pattern is a bound
/// parameter (a `&str`, a `String`) or a text expression; the result is a `bool`, nullable when an operand is.
pub trait RegexExpressionMethods: Expression + Sized
where
    <Self as Expression>::SqlType: TextOrNullableText,
{
    /// `self ~ pattern`: the text matches the pattern (case-sensitive; a pattern is not anchored).
    fn regex_match<T>(self, pattern: T) -> RegexMatch<Self, T::Expression>
    where
        T: AsExpression<Text>,
    {
        RegexMatch::new(self, pattern.as_expression())
    }

    /// `self !~ pattern`: the text does not match the pattern.
    fn regex_not_match<T>(self, pattern: T) -> RegexNotMatch<Self, T::Expression>
    where
        T: AsExpression<Text>,
    {
        RegexNotMatch::new(self, pattern.as_expression())
    }

    /// `self ~* pattern`: matches, ignoring case.
    fn regex_match_insensitive<T>(self, pattern: T) -> RegexMatchInsensitive<Self, T::Expression>
    where
        T: AsExpression<Text>,
    {
        RegexMatchInsensitive::new(self, pattern.as_expression())
    }

    /// `self !~* pattern`: does not match, ignoring case.
    fn regex_not_match_insensitive<T>(
        self,
        pattern: T,
    ) -> RegexNotMatchInsensitive<Self, T::Expression>
    where
        T: AsExpression<Text>,
    {
        RegexNotMatchInsensitive::new(self, pattern.as_expression())
    }
}

impl<T> RegexExpressionMethods for T
where
    T: Expression,
    <T as Expression>::SqlType: TextOrNullableText,
{
}

diesel::postfix_operator!(
    TextAsJsonb,
    "::jsonb",
    ConditionalNullability diesel::sql_types::Jsonb,
    backend: Pg
);

/// The conversion of a text to `jsonb` (`text::jsonb`: the text is PARSED, and an invalid one is an error of the statement,
/// which is why the statements guard it with [`pg_input_is_valid`]). diesel has a typed cast from `json` and to `text`, none
/// from `text` to `jsonb`; the incident metadata is a `TEXT` column that is read as `jsonb` (`metadata_json::jsonb`).
pub trait TextToJsonbMethods: Expression + Sized
where
    <Self as Expression>::SqlType: TextOrNullableText,
{
    /// `self::jsonb`: `jsonb` for a `text` expression, `Nullable<jsonb>` for a nullable one.
    fn parse_as_jsonb(self) -> TextAsJsonb<Self> {
        TextAsJsonb::new(self)
    }
}

impl<T> TextToJsonbMethods for T
where
    T: Expression,
    <T as Expression>::SqlType: TextOrNullableText,
{
}
