-- VEZHA-29 S-RAW-1: the one migration-defined helper the raw-SQL removal program needs from the first wave (plan section 3). A column-dependent
-- interval, `make_interval(secs => GREATEST(c.offline_threshold_seconds, $2))` of the offline watchdog, has no typed form: a named-argument call
-- cannot be declared as a diesel SQL function. This function takes the seconds POSITIONALLY and answers exactly what
-- `make_interval(secs => ..)` answers (IMMUTABLE and PARALLEL SAFE like it; STRICT: a NULL in is a NULL out, as there). S-RAW-2 declares it
-- (`define_sql_function!`) and S-RAW-5 calls it.
CREATE OR REPLACE FUNCTION vezha_interval_secs(p_secs double precision) RETURNS interval
    LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT
    AS $vezha29s1$ SELECT make_interval(secs => p_secs) $vezha29s1$;
