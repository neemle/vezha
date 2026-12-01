//! The channel repository port (VEZHA-208 S7a, DECLARED ONLY): where the notification channels a person set up are stored.
//! Today `http/notifications.rs` and `alert_eval.rs` read and write the `notification_channels` table with SQL of their own; the
//! Postgres adapter and the move of those handlers are S7b (together with the storage of the new channel kinds). This slice adds
//! the trait and its in-memory double (`testing::InMemoryChannels`) so that the use cases of S7b and the policy engine of S9 are
//! written against a port from the start, and no SQL.
//!
//! The shape follows the table as it is (`id`, `user_id`, `type`, `config_json`, `display_name`, `verified`, `created_at`); it is
//! PROVISIONAL in two ways S7b settles: the audit rows (the write methods will take the actor and the client address, as
//! [`crate::ProcessFavorites`] does, and write the audit row in the same unit), and the secrets (the config of a stored channel
//! holds tokens and webhook URLs: S7b decides the sealing, by [`crate::NotificationChannel::secret_fields`], before an adapter
//! writes one).

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::Timestamp;

use crate::repo::RepoError;

/// A stored channel.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredChannel {
    /// The channel.
    pub id: Uuid,
    /// The user it belongs to.
    pub user_id: Uuid,
    /// The kind, in the spelling that is stored (`Email`, `Telegram` today; the lowercase kinds of the new channels).
    pub kind: String,
    /// The config as stored (JSON text). Holds secrets: never logged (`Debug` prints its length).
    pub config_json: String,
    /// The name shown to the user.
    pub display_name: Option<String>,
    /// Whether the destination was verified (a code sent and entered).
    pub verified: bool,
    /// When the row was stored.
    pub created_at: Timestamp,
}

impl std::fmt::Debug for StoredChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredChannel")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("kind", &self.kind)
            .field("config_json_len", &self.config_json.len())
            .field("verified", &self.verified)
            .finish_non_exhaustive()
    }
}

/// A channel to store: the id comes from the caller (the port has no random source).
#[derive(Clone, PartialEq, Eq)]
pub struct NewChannel {
    /// The id of the new channel.
    pub id: Uuid,
    /// The owner.
    pub user_id: Uuid,
    /// The kind.
    pub kind: String,
    /// The config (JSON text).
    pub config_json: String,
    /// The name shown to the user.
    pub display_name: Option<String>,
}

impl std::fmt::Debug for NewChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewChannel")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("kind", &self.kind)
            .field("config_json_len", &self.config_json.len())
            .finish_non_exhaustive()
    }
}

/// The notification channels.
#[async_trait]
pub trait ChannelRepo: Send + Sync {
    /// The channels of `user`, oldest first; empty for a user without any.
    async fn list_for_user(&self, user: Uuid) -> Result<Vec<StoredChannel>, RepoError>;

    /// The channel `id`; `None` when there is none.
    async fn get(&self, id: Uuid) -> Result<Option<StoredChannel>, RepoError>;

    /// Stores `new` (not verified); the row as stored. An id that exists is [`RepoError::Conflict`] and nothing is written.
    async fn create(&self, new: NewChannel) -> Result<StoredChannel, RepoError>;

    /// Deletes the channel `id`; `true` when a row was deleted, `false` when there was none (a delete that lost a race is not
    /// an error).
    async fn delete(&self, id: Uuid) -> Result<bool, RepoError>;
}
