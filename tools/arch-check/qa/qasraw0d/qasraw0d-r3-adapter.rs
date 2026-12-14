
// ===== QA R3 (adapter): diesel macros that carry text and are not on the macro list =====
mod qa_r3 {
    // the exported-but-hidden helper of diesel's own `infix_operator!`: the operator text is spliced verbatim
    diesel::__diesel_infix_operator!(QaEvilOp, " ; select pg_sleep(100) ; ", ConstantNullability diesel::sql_types::Bool);
}
