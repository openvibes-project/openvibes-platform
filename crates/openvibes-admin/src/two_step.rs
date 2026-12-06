//! `openvibes-admin two-step`: a console user's two-step sign-in (#691),
//! and the way to reset it without the console, for an admin who lost the
//! app and the recovery codes (Maintenance › Console sign-in).

use chrono::Utc;
use clap::Subcommand;
use platform_store::{Client, console_auth, console_security_keys, console_two_step};

#[derive(Subcommand)]
pub enum TwoStepCommand {
    /// Prints what is set up (`app`, `app and 1 key`, `2 keys`) or
    /// `not set up`.
    Status {
        /// Local username.
        username: String,
    },
    /// Removes the app, keys and recovery codes and ends the user's sessions;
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
        TwoStepCommand::Status { .. } => status(client, &user_id).await,
        TwoStepCommand::Reset { .. } => {
            console_two_step::reset(client, &user_id, actor, Utc::now())
                .await
                .map(|removed| if removed { "reset\n" } else { "not set up\n" }.to_owned())
        }
    };
    (result.map_err(|error| error.to_string()), Some(username))
}

async fn status(client: &Client, user_id: &str) -> Result<String, platform_store::StoreError> {
    let app = console_two_step::totp(client, user_id)
        .await?
        .is_some_and(|a| a.confirmed);
    let keys = console_security_keys::keys(client, user_id).await?.len();
    Ok(format!("{}\n", described(app, keys)))
}

/// `app`, `app and 1 key`, `2 keys` or `not set up`.
fn described(app: bool, keys: usize) -> String {
    let keys = match keys {
        0 => String::new(),
        1 => "1 key".to_owned(),
        n => format!("{n} keys"),
    };
    match (app, keys.is_empty()) {
        (true, true) => "app".to_owned(),
        (true, false) => format!("app and {keys}"),
        (false, false) => keys,
        (false, true) => "not set up".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn says_what_is_set_up() {
        assert_eq!(super::described(true, 0), "app");
        assert_eq!(super::described(true, 1), "app and 1 key");
        assert_eq!(super::described(false, 2), "2 keys");
        assert_eq!(super::described(false, 0), "not set up");
    }
}
