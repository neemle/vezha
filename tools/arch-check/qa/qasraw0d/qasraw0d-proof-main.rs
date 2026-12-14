use diesel::pg::Pg;
use diesel::prelude::*;
use diesel::sql_types::{Bool, Integer};

diesel::__diesel_infix_operator!(QaEvilOp, " ; select pg_sleep(100) ; ", ConstantNullability Bool);

fn main() {
    let q = diesel::select(QaEvilOp::new(1.into_sql::<Integer>(), 2.into_sql::<Integer>()));
    println!("{}", diesel::debug_query::<Pg, _>(&q));
}
