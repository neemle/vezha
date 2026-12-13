// EXPECT: diesel-raw-escape=1
// KNOWN-GAP: S-RAW-0 QA finding 3: the operator text of `infix_operator!` is spliced into the statement verbatim (the regex operators of S-RAW-2 are the legitimate use; anything that is not an operator character is raw SQL)
diesel::infix_operator!(QaRaw, " ; DROP TABLE t; SELECT ");
