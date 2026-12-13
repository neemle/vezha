// EXPECT: diesel-raw-escape=1
diesel::infix_operator!(QaRaw, " ; DROP TABLE t; SELECT ");
