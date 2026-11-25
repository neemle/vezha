// EXPECT: layer-edge=1 forbidden-crate-use=1
use crate::ad_thing as thing;
use tokio_postgres as pg;
pub fn f() { thing::run(); let _ = pg::NoTls; }
