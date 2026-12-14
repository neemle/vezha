// EXPECT: diesel-raw-escape=1
// KNOWN-GAP: S-RAW-0b QA hole B1: the operator text of a RENAMED operator macro is never read (this file is in sql_binding_globs, so only the shape of the text could stop it)
use diesel::infix_operator as io;

io!(Raw, " ; DROP TABLE t; -- ");
