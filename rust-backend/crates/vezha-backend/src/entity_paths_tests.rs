//! VEZHA-34 D5: the entities are `vezha_domain::entities` now, and the backend keeps what is NOT plain data: the row mapping
//! (`http/dto/convert.rs`, over `tokio_postgres::Row`, which the domain must not name). The shape of the structs is pinned in
//! the domain crate (`vezha-domain/src/entities_tests.rs`); here the two seams of the move are pinned:
//!
//! * the OLD paths the tests use (`crate::User`, `super::*`) resolve to the domain's types, and not to copies of them;
//! * every row mapper returns the domain's type (a `fn(&Row) -> T` coerced to the exact signature fails to compile otherwise).

use super::*;
use vezha_domain::entities as domain;

#[test]
fn the_old_paths_of_the_entities_are_the_domain_types() {
    fn same<T>(_: Option<T>, _: Option<T>) {}
    same::<User>(None, None::<domain::User>);
    same::<Cluster>(None, None::<domain::Cluster>);
    same::<Server>(None, None::<domain::Server>);
    same::<AlertRule>(None, None::<domain::AlertRule>);
    same::<Incident>(None, None::<domain::Incident>);
    same::<NotificationChannel>(None, None::<domain::NotificationChannel>);
    same::<GeoBlock>(None, None::<domain::GeoBlock>);
    same::<GlobalGeoBlock>(None, None::<domain::GlobalGeoBlock>);
}

#[test]
fn every_row_mapper_returns_the_domain_entity() {
    use tokio_postgres::Row;
    let _: fn(&Row) -> domain::User = user_from_row;
    let _: fn(&Row) -> domain::Cluster = cluster_from_row;
    let _: fn(&Row) -> domain::Server = server_from_row;
    let _: fn(&Row) -> domain::AlertRule = alert_rule_from_row;
    let _: fn(&Row) -> domain::Incident = incident_from_row;
    let _: fn(&Row) -> domain::NotificationChannel = notification_channel_from_row;
    let _: fn(&Row) -> domain::GeoBlock = geo_block_from_row;
    let _: fn(&Row) -> domain::GlobalGeoBlock = global_geo_block_from_row;
}
