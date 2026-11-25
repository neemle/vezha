mod rules;
mod store;
mod web;

fn main() {
    web::handle();
    store::get();
    rules::check();
}
