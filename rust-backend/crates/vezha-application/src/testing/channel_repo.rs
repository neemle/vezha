//! The channel repository double (VEZHA-208 S7a) and the small contract suite its port declares. No adapter implements the port
//! yet (S7b): the suite is run against the double only, and is the text an adapter has to pass when it arrives.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use uuid::Uuid;

use crate::channel_repo::{ChannelRepo, NewChannel, StoredChannel};
use crate::clock::Clock;
use crate::repo::RepoError;

#[derive(Default)]
struct State {
    /// in insertion order
    rows: Vec<StoredChannel>,
    failing: Option<RepoError>,
}

/// The in-memory channels.
pub struct InMemoryChannels {
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
}

impl InMemoryChannels {
    /// An empty store stamping rows with `clock` (the real column is the database's clock).
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        InMemoryChannels {
            clock,
            state: Mutex::new(State::default()),
        }
    }

    /// `Some(error)`: every call fails with it until called again with `None`; nothing is changed by a failing call.
    pub fn fail_with(&self, error: Option<RepoError>) {
        self.lock().failing = error;
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn up(&self) -> Result<MutexGuard<'_, State>, RepoError> {
        let state = self.lock();
        match &state.failing {
            Some(error) => Err(error.clone()),
            None => Ok(state),
        }
    }
}

#[async_trait]
impl ChannelRepo for InMemoryChannels {
    async fn list_for_user(&self, user: Uuid) -> Result<Vec<StoredChannel>, RepoError> {
        let state = self.up()?;
        let mut rows: Vec<StoredChannel> = state
            .rows
            .iter()
            .filter(|c| c.user_id == user)
            .cloned()
            .collect();
        // oldest first; equal dates keep their insertion order (the sort is stable)
        rows.sort_by_key(|c| c.created_at);
        Ok(rows)
    }

    async fn get(&self, id: Uuid) -> Result<Option<StoredChannel>, RepoError> {
        Ok(self.up()?.rows.iter().find(|c| c.id == id).cloned())
    }

    async fn create(&self, new: NewChannel) -> Result<StoredChannel, RepoError> {
        let mut state = self.up()?;
        if state.rows.iter().any(|c| c.id == new.id) {
            return Err(RepoError::Conflict {
                constraint: Some("notification_channels_pkey".into()),
            });
        }
        let row = StoredChannel {
            id: new.id,
            user_id: new.user_id,
            kind: new.kind,
            config_json: new.config_json,
            display_name: new.display_name,
            verified: false,
            created_at: self.clock.now(),
        };
        state.rows.push(row.clone());
        Ok(row)
    }

    async fn delete(&self, id: Uuid) -> Result<bool, RepoError> {
        let mut state = self.up()?;
        let before = state.rows.len();
        state.rows.retain(|c| c.id != id);
        Ok(state.rows.len() != before)
    }
}

fn new_channel(id: u128, user: Uuid, kind: &str) -> NewChannel {
    NewChannel {
        id: Uuid::from_u128(id),
        user_id: user,
        kind: kind.to_string(),
        config_json: "{\"k\":\"v\"}".to_string(),
        display_name: Some(format!("channel {id}")),
    }
}

/// The channel repository. `settle` lets time pass so that a row stored after the call has a later `created_at` than one stored
/// before it (the real database's clock moves by itself; the double's is the test's).
pub async fn port_contract_channel_repo<F>(
    repo: &dyn ChannelRepo,
    user: Uuid,
    other_user: Uuid,
    settle: F,
) where
    F: Fn(),
{
    assert!(
        repo.list_for_user(user)
            .await
            .expect("channels: list")
            .is_empty(),
        "channels: a user with no channel has an empty list"
    );
    assert_eq!(
        repo.get(Uuid::from_u128(0xdead))
            .await
            .expect("channels: get"),
        None,
        "channels: no such channel is None"
    );

    let first = repo
        .create(new_channel(1, user, "Email"))
        .await
        .expect("channels: create");
    assert_eq!(
        (first.id, first.user_id, first.kind.as_str(), first.verified),
        (Uuid::from_u128(1), user, "Email", false),
        "channels: a created channel is stored as given, not verified"
    );
    settle();
    repo.create(new_channel(2, user, "slack"))
        .await
        .expect("channels: create a second");
    repo.create(new_channel(3, other_user, "ntfy"))
        .await
        .expect("channels: create another user's");

    let listed = repo.list_for_user(user).await.expect("channels: list");
    assert_eq!(
        listed.iter().map(|c| c.id).collect::<Vec<_>>(),
        vec![Uuid::from_u128(1), Uuid::from_u128(2)],
        "channels: the list holds the user's channels only, oldest first"
    );
    assert_eq!(
        repo.get(Uuid::from_u128(3))
            .await
            .expect("channels: get")
            .map(|c| c.user_id),
        Some(other_user),
        "channels: get finds a channel of any user"
    );

    match repo.create(new_channel(1, user, "Telegram")).await {
        Err(RepoError::Conflict { .. }) => {}
        other => panic!("channels: an id that exists is a Conflict, got {other:?}"),
    }
    assert_eq!(
        repo.get(Uuid::from_u128(1))
            .await
            .expect("channels: get")
            .map(|c| c.kind),
        Some("Email".to_string()),
        "channels: a refused create writes nothing"
    );

    assert!(
        repo.delete(Uuid::from_u128(1))
            .await
            .expect("channels: delete"),
        "channels: deleting a channel says so"
    );
    assert!(
        !repo
            .delete(Uuid::from_u128(1))
            .await
            .expect("channels: delete again"),
        "channels: deleting it again is false, not an error"
    );
    assert_eq!(
        repo.list_for_user(user)
            .await
            .expect("channels: list")
            .len(),
        1,
        "channels: the deleted channel is gone"
    );
}
