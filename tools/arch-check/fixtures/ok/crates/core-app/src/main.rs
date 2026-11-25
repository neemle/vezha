mod rules;
mod store;
mod web;

fn main() {
    web::handle();
    store::get();
    rules::check();
    let _ = core_domain::pure::add(1, 2);
    let _ = core_adapter::subject();
}
