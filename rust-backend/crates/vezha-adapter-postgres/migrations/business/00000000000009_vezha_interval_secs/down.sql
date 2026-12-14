-- VEZHA-29 S-RAW-1: takes the helper back. Nothing in the schema depends on it (a caller is application code, declared by a later slice), so it is
-- a plain drop; running it twice is harmless. ONE statement: atomic by itself, whichever way it is run (psql -f, with or without -1, or the
-- facility, which wraps it in a transaction).
DROP FUNCTION IF EXISTS vezha_interval_secs(double precision);
