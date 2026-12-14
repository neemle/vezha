// EXPECT: embed-migrations-outside-adapter=7
// S-RAW-0: the migration facility belongs to the adapter crate: every name of it elsewhere is a finding
extern crate diesel_migrations;
use diesel_migrations::embed_migrations;
use diesel_migrations::MigrationHarness;
use diesel::migration::Migration;

pub const M: E = embed_migrations!("migrations");
pub const N: E = diesel_migrations::embed_migrations!("migrations");
pub fn run<H: MigrationHarness<Pg>>(_h: &mut H) {}
pub fn quiet() { let migrations = 1; let _ = migrations; }
