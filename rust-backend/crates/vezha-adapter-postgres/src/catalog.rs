//! The catalogue relations the application reads, as diesel's `table!` declarations (VEZHA-29 S-RAW-2): `pg_class`, `pg_index`,
//! `pg_indexes`, `pg_inherits`, `pg_extension` and `information_schema.columns`. They are the typed form of the statements that
//! ask the database what it has (does the table exist, is the index there and valid, which partitions does a table have, is
//! TimescaleDB installed, which columns does a table carry), so no slice that needs one writes a string. The declared function
//! [`crate::functions::to_regclass`] is the other half (`pg_class.oid = to_regclass(name)`).
//!
//! A catalogue relation is declared with the columns the planned slices read, not with all of them (a catalogue has dozens and
//! changes with the server's major version): `tests/schema_reflection.rs` reads each declared column back from
//! `information_schema.columns` and compares the name and the type, so a column a server renames or retypes turns the test red,
//! and a column that is missing from this file is simply not readable yet (add it here, in the slice that needs it, and the test
//! covers it from then on).
//!
//! The SQL type of a catalogue column is not always the one diesel has a name for. What was declared, and why it reads:
//!
//! * `name` (`relname`, `indexname`, ..) is declared `Text`: its binary form is the bytes of the string, which is what `Text` reads;
//! * `"char"` (`relkind`) is `CChar`, read as a `u8` (`b'r'` an ordinary table, `b'p'` a partitioned one, `b'i'` an index, `b'v'`
//!   a view, `b'm'` a materialised view);
//! * `oid` is `Oid` (a `u32`); `pg_node_tree` (`relpartbound`) is declared `Text` (its binary form is its text);
//! * `int2vector` (`indkey`) is `Array<Int2>` (its binary form is that of an array of `int2`, the lower bound 0 is ignored);
//! * the `information_schema` columns of the domain types `sql_identifier`, `character_data`, `yes_or_no` and `cardinal_number`
//!   are `Text` and `Int4` (a domain travels as its base type).
//!
//! None of these tables is created, altered or written by the application, and none is ever joined with a business table; they
//! appear together in queries only with each other (`allow_tables_to_appear_in_same_query!` at the end).

diesel::table! {
    /// A relation of the database (a table, an index, a view, a sequence, ..): its name, the schema's oid, the kind
    /// (`relkind`), whether it is a partition of another table, and, for a partition, the bound it covers (`relpartbound`, the
    /// text of a `pg_node_tree`: it is read with the server's own `pg_get_expr`, never parsed in Rust).
    pg_class (oid) {
        oid -> Oid,
        relname -> Text,
        relnamespace -> Oid,
        relpersistence -> CChar,
        relkind -> CChar,
        relnatts -> Int2,
        relispartition -> Bool,
        relpartbound -> Nullable<Text>,
    }
}

diesel::table! {
    /// An index (`indexrelid`, the oid of its `pg_class` row) of a table (`indrelid`): whether it is unique, the primary key,
    /// valid (a failed `CREATE INDEX CONCURRENTLY` leaves an invalid one) and ready, how many columns it has and which
    /// (`indkey`: the column numbers, `attnum`, which equal the `ordinal_position` of `information_schema.columns` in a table
    /// that never dropped a column).
    pg_index (indexrelid) {
        indexrelid -> Oid,
        indrelid -> Oid,
        indnatts -> Int2,
        indnkeyatts -> Int2,
        indisunique -> Bool,
        indisprimary -> Bool,
        indisvalid -> Bool,
        indisready -> Bool,
        indkey -> Array<Int2>,
    }
}

diesel::table! {
    /// The indexes by name (a view over `pg_index`): the schema, the table, the index and its definition as the server
    /// prints it.
    pg_indexes (schemaname, tablename, indexname) {
        schemaname -> Text,
        tablename -> Text,
        indexname -> Text,
        tablespace -> Nullable<Text>,
        indexdef -> Text,
    }
}

diesel::table! {
    /// The inheritance and partition edges: the child (`inhrelid`), its parent (`inhparent`), the child's position among the
    /// parent's and whether it is being detached.
    pg_inherits (inhrelid, inhparent) {
        inhrelid -> Oid,
        inhparent -> Oid,
        inhseqno -> Int4,
        inhdetachpending -> Bool,
    }
}

diesel::table! {
    /// An installed extension (`timescaledb` is the one the metrics code asks for).
    pg_extension (oid) {
        oid -> Oid,
        extname -> Text,
        extowner -> Oid,
        extnamespace -> Oid,
        extrelocatable -> Bool,
        extversion -> Text,
    }
}

diesel::table! {
    // An explicit `use` replaces the macro's default `use diesel::sql_types::*`, whose module `is_nullable` would clash with
    // the column of that name.
    use diesel::sql_types::{Int4, Nullable, Text};

    /// The columns of the tables and views the current role may see, `information_schema` form (the portable one the
    /// baseline tests and the schema reflection read): the position, the SQL type (`data_type`, and for an array the element's
    /// type under `udt_name` with a leading underscore) and whether the column may be NULL (`'YES'` / `'NO'`).
    information_schema.columns (table_schema, table_name, column_name) {
        table_catalog -> Text,
        table_schema -> Text,
        table_name -> Text,
        column_name -> Text,
        ordinal_position -> Int4,
        column_default -> Nullable<Text>,
        is_nullable -> Text,
        data_type -> Text,
        udt_name -> Text,
    }
}

diesel::allow_tables_to_appear_in_same_query!(
    pg_class,
    pg_index,
    pg_indexes,
    pg_inherits,
    pg_extension,
    columns
);
