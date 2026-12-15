-- VEZHA-29 S-RAW-9b: takes the three views of `up.sql` back. Nothing in the schema depends on them (a reader is application code of the
-- release that has the views), so the drop is plain; running it twice is harmless. ONE statement: atomic by itself, whichever way it is run
-- (psql -f, with or without -1, or the facility, which wraps it in a transaction).
DROP VIEW IF EXISTS vezha_license_counts, vezha_server_counts, vezha_cluster_counts;
