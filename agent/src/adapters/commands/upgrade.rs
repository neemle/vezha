//! The agent upgrade command: the offer (URL, checksum, signature, size, platform scope) goes to
//! `upgrade::perform_upgrade_scoped`, which refuses or swaps the binary; the answer is sent from a
//! task of its own (the download must not stop the message loop).

use crate::ports::command::{CommandHandler, LocalBoxFuture, Outcome};
use crate::wire::{Command, CommandType};

use super::{failed, param, succeeded};

pub struct UpgradeHandler;

impl CommandHandler for UpgradeHandler {
    fn family(&self) -> &'static str {
        "upgrade"
    }

    fn handles(&self, command_type: CommandType) -> bool {
        command_type == CommandType::UpgradeAgent
    }

    fn handle(&self, command: Command) -> LocalBoxFuture<'_, Outcome> {
        Box::pin(async move {
            let url = param(&command, "download_url");
            let sha = param(&command, "expected_sha256");
            let ver = param(&command, "target_version");
            let sig = param(&command, "signature_b64");
            // The size of the binary, from the backend (VEZHA-225); an older backend
            // sends none, and the download is then bounded by the named cap.
            let size = crate::upgrade::expected_size_param(&command.params);
            // platform and expiry the signature covers (VEZHA-23 item 6; used only
            // by a build that embeds the signing key)
            let scope = crate::upgrade::scope_from_params(&command.params);
            let command_id = command.command_id;
            Outcome::Deferred(Box::pin(async move {
                Some(
                    match crate::upgrade::perform_upgrade_scoped(
                        &url, &sha, &ver, &sig, size, &scope,
                    )
                    .await
                    {
                        Ok(_) => {
                            succeeded(command_id, crate::upgrade::upgrade_started_output(&ver))
                        }
                        Err(e) => {
                            // The reason also goes to the backend in the result, but
                            // an operator reading this host's log needs it here.
                            tracing::warn!("Upgrade refused or failed: {e}");
                            failed(command_id, e.to_string())
                        }
                    },
                )
            }))
        })
    }
}
