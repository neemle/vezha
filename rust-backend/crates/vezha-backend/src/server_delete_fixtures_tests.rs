//! TEST ONLY (VEZHA-29 S-RAW-7): the statements the server delete ran BEFORE it became the `ServerRegistry::delete` unit of the Postgres
//! adapter, kept as TEST fixtures. The old characterization tests use their text as the premise of a scenario (a database whose legacy
//! foreign key refuses the server's row, a second session that waits on the first's delete, an id nobody has, the legacy table present
//! or not) and run it on a probe connection of their own; the production code holds no copy of any of them. They are re-exported at the
//! crate root under their old names (`crate::DELETE_SERVER_SQL`, ...), so those tests read as they did.

/// The one statement of `delete_server` (VEZHA-68), as it was: the dependents in the order the handler always used (the events of the
/// server's incidents, the incidents, the server's `server_reconnect` code of the unified `otps` table), then the server's row.
pub(crate) const DELETE_SERVER_SQL: &str = "WITH dead_events AS ( \
       DELETE FROM incident_events \
       WHERE incident_id IN (SELECT id FROM incidents WHERE server_id = $1) RETURNING 1 \
     ), dead_incidents AS ( \
       DELETE FROM incidents WHERE server_id = $1 RETURNING 1 \
     ), dead_otps AS ( \
       DELETE FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = $1 RETURNING 1 \
     ) \
     DELETE FROM servers WHERE id = $1";

/// Is the legacy `enrollment_otps` table there?
pub(crate) const LEGACY_ENROLLMENT_OTPS_PROBE_SQL: &str =
    "SELECT to_regclass('enrollment_otps') IS NOT NULL";
