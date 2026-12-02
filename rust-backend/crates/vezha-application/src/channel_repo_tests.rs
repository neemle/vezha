use std::sync::Arc;

use uuid::Uuid;

use crate::testing::{InMemoryChannels, ManualClock, block_on, port_contract_channel_repo};
use crate::{ChannelRepo, NewChannel, RepoError};

#[test]
fn the_double_passes_the_contract() {
    let clock = Arc::new(ManualClock::at_unix(1_798_761_600));
    let repo = InMemoryChannels::new(clock.clone());
    block_on(port_contract_channel_repo(
        &repo,
        Uuid::from_u128(0xa1),
        Uuid::from_u128(0xa2),
        || clock.advance_seconds(1),
    ));
}

#[test]
fn a_failing_store_fails_every_call_and_changes_nothing() {
    let clock = Arc::new(ManualClock::at_unix(1_798_761_600));
    let repo = InMemoryChannels::new(clock);
    let user = Uuid::from_u128(1);
    let new = NewChannel {
        id: Uuid::from_u128(9),
        user_id: user,
        kind: "ntfy".to_string(),
        config_json: "{}".to_string(),
        display_name: None,
    };
    repo.fail_with(Some(RepoError::ConnectionLost));
    assert_eq!(
        block_on(repo.create(new.clone())),
        Err(RepoError::ConnectionLost)
    );
    assert_eq!(
        block_on(repo.list_for_user(user)),
        Err(RepoError::ConnectionLost)
    );
    assert_eq!(block_on(repo.get(new.id)), Err(RepoError::ConnectionLost));
    assert_eq!(
        block_on(repo.delete(new.id)),
        Err(RepoError::ConnectionLost)
    );
    repo.fail_with(None);
    assert!(
        block_on(repo.list_for_user(user))
            .expect("up again")
            .is_empty()
    );
}

#[test]
fn a_stored_channel_prints_the_length_of_its_config_not_the_config() {
    let new = NewChannel {
        id: Uuid::from_u128(9),
        user_id: Uuid::from_u128(1),
        kind: "slack".to_string(),
        config_json: "{\"url\":\"hook.example.test/SECRETSECRET\"}".to_string(),
        display_name: Some("ops".to_string()),
    };
    assert!(!format!("{new:?}").contains("SECRETSECRET"));
    let clock = Arc::new(ManualClock::at_unix(1_798_761_600));
    let stored = block_on(InMemoryChannels::new(clock).create(new)).expect("stored");
    assert!(!format!("{stored:?}{stored:#?}").contains("SECRETSECRET"));
}
