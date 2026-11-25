mod rules;
mod store;
mod store2;
mod web;

fn main() {
    web::handle();
    store::get();
    store2::get2();
    rules::check();
}
