//! `openvibes-admin two-step`: a console user's two-step sign-in (#691),
//! and the way to reset it without the console, for an admin who lost the
//! app and the recovery codes (Maintenance › Console sign-in).

use chrono::Utc;
use clap::Subcommand;
use platform_store::{Client, console_auth, console_two_step};

#[derive(Subcommand)]
pub enum TwoStepCommand {
    /// Prints `app` or `not set up`.
    Status {
        /// Local username.
        username: String,
    },
    /// Removes the app and recovery codes and ends the user's sessions;
    /// prints `reset` or `not set up`.
    Reset {
        /// Local username.
        username: String,
    },
}

impl TwoStepCommand {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Status { .. } => "two-step status",
            Self::Reset { .. } => "two_step.reset",
        }
    }
}

pub async fn run(
    command: &TwoStepCommand,
    client: &mut Client,
    actor: &str,
) -> (Result<String, String>, Option<String>) {
    let (TwoStepCommand::Status { username } | TwoStepCommand::Reset { username }) = command;
    let username = username.to_ascii_lowercase();
    let user_id = match console_auth::credential_by_username(client, &username).await {
        Ok(Some(credential)) => credential.user_id,
        Ok(None) => {
            return (
                Err(format!("no local user named {username}")),
                Some(username),
            );
        }
        Err(error) => return (Err(error.to_string()), Some(username)),
    };
    let result = match command {
        TwoStepCommand::Status { .. } => {
            console_two_step::totp(&*client, &user_id).await.map(|app| {
                if app.is_some_and(|a| a.confirmed) {
                    "app\n"
                } else {
                    "not set up\n"
                }
                .to_owned()
            })
        }
        TwoStepCommand::Reset { .. } => {
            console_two_step::remove(client, &user_id, actor, Utc::now())
                .await
                .map(|removed| if removed { "reset\n" } else { "not set up\n" }.to_owned())
        }
    };
    (result.map_err(|error| error.to_string()), Some(username))
}
