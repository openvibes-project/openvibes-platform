//! What a run is (an update, a backup, the install…): its titles, its
//! result line and its password bar's words. Split from `run.rs` (size).

/// What a OpenVIBES › Operating system run does.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OsAction {
    Check,
    /// Upgrades `packages` packages (the count of the last check); `kernel`
    /// says the last check found a new kernel among them.
    Update {
        packages: u32,
        kernel: bool,
    },
    Restart,
    PowerOff,
}

/// System › Network.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetAction {
    /// The new settings; `host` says the host name is part of it.
    Apply { host: bool },
    /// Keep the new settings.
    Keep,
    /// Put the old settings back now.
    Revert,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Kind {
    Update {
        to: String,
        /// "agent 0.2.9": the packages that are newer when the admin is
        /// not, so the words name what changes, not the installed version.
        others: Option<String>,
    },
    Backup {
        file: String,
    },
    Check,
    Fix,
    Uninstall {
        everything: bool,
        /// The appliance's Reset (#667).
        reset: bool,
    },
    /// The Database page's reads.
    Report,
    /// The appliance asks GitHub for the newest release (#674).
    Release,
    /// A new one-time password for the console's admin.
    SignIn,
    /// Single sign-on turned off.
    SsoOff,
    /// Password sign-in turned on again (#691).
    PasswordsOn,
    /// The console admin's two-step sign-in reset (#691).
    TwoStepReset,
    /// OpenVIBES › Shell: the password, then the operator's shell.
    Shell,
    /// The first install, run from the Install screens.
    Install,
    /// Your own CA's request (`accept`: its two certificates), before install.
    Ca {
        accept: bool,
    },
    /// Ports moved; `what` is the title.
    Ports {
        what: String,
        /// The result line, without how long it took.
        done: String,
    },
    /// A reverse proxy in front of the console (#749).
    Proxy {
        /// The result line, without how long it took.
        done: String,
    },
    /// New certificates for changed names; `what` is the title.
    Names {
        what: String,
        /// The result line, without how long it took.
        done: String,
    },
    /// A new intermediate (OpenVIBES › Certificates › Replace).
    Replace {
        /// The result line, without how long it took.
        done: String,
    },
    /// The console's own certificate used (`set`), or a self-signed one again.
    ConsoleCert {
        set: bool,
        /// The result line, without how long it took.
        done: String,
    },
    /// OpenVIBES › Operating system.
    Os(OsAction),
    /// System › Network.
    Net(NetAction),
    /// System › Time.
    Time,
    /// System › SSH.
    Ssh,
    /// Appliance settings › Updates (#675).
    Updates,
    /// Accounts (#782): add or remove an account or a key; `done` is the
    /// result line.
    Account {
        done: String,
    },
    /// System › Login password.
    LoginPassword,
}

impl Kind {
    /// Reads, which may be dropped: Home does not show them, Quit does not wait.
    pub fn background(&self) -> bool {
        matches!(self, Kind::Check | Kind::Report | Kind::Release)
    }
    pub fn doing(&self) -> String {
        match self {
            Kind::Update {
                others: Some(what), ..
            } => format!("Updating {what}"),
            Kind::Update { to, .. } => format!("Updating to {to}"),
            Kind::Backup { .. } => "Backing up".into(),
            Kind::Check => "Checking every step".into(),
            Kind::Fix => "Repairing".into(),
            Kind::Uninstall { reset: true, .. } => "Resetting".into(),
            Kind::Uninstall { .. } => "Uninstalling".into(),
            Kind::Report => "Reading the database".into(),
            Kind::Release => "Asking GitHub for the newest release".into(),
            Kind::SignIn => "Resetting the admin password".into(),
            Kind::SsoOff => "Turning single sign-on off".into(),
            Kind::PasswordsOn => "Turning password sign-in on".into(),
            Kind::TwoStepReset => "Resetting the admin's two-step sign-in".into(),
            Kind::Shell => "Opening the shell".into(),
            Kind::Install => "Installing".into(),
            Kind::Ca { accept: false } => "Making the request".into(),
            Kind::Ca { accept: true } => "Adding the certificates".into(),
            Kind::Ports { what, .. } => what.clone(),
            Kind::Names { what, .. } => what.clone(),
            Kind::Proxy { .. } => "Changing the reverse proxy".into(),
            Kind::Replace { .. } => "Replacing the agent CA".into(),
            Kind::ConsoleCert { set: true, .. } => "Using your certificate".into(),
            Kind::ConsoleCert { set: false, .. } => {
                "Going back to a self-signed certificate".into()
            }
            Kind::Os(OsAction::Check) => "Checking for updates".into(),
            Kind::Os(OsAction::Update { packages, .. }) => {
                format!("Updating {packages} packages")
            }
            Kind::Os(OsAction::Restart) => "Restarting".into(),
            Kind::Os(OsAction::PowerOff) => "Shutting down".into(),
            Kind::Net(NetAction::Apply { .. }) => "Applying the network settings".into(),
            Kind::Net(NetAction::Keep) => "Keeping the settings".into(),
            Kind::Net(NetAction::Revert) => "Putting the old settings back".into(),
            Kind::Time => "Setting the time".into(),
            Kind::Ssh => "Changing how people sign in".into(),
            Kind::Updates => "Saving the updates".into(),
            Kind::Account { .. } => "Changing the accounts".into(),
            Kind::LoginPassword => "Changing the login password".into(),
        }
    }
    pub fn done(&self) -> String {
        match self {
            Kind::Update {
                others: Some(what), ..
            } => format!("Updated: {what}"),
            Kind::Update { to, .. } => format!("Updated to {to}"),
            Kind::Backup { .. } => "Backed up".into(),
            Kind::Check => "Checked".into(),
            Kind::Fix => "Repaired".into(),
            Kind::Uninstall { reset: true, .. } => "The appliance is reset".into(),
            Kind::Uninstall { .. } => "OpenVIBES is removed".into(),
            Kind::Report => "Read".into(),
            Kind::Release => "Checked".into(),
            Kind::SignIn => "Admin password reset".into(),
            Kind::SsoOff => "Single sign-on is off".into(),
            Kind::PasswordsOn => "Password sign-in is on".into(),
            Kind::TwoStepReset => "The admin's two-step sign-in is reset".into(),
            Kind::Shell => "Shell opened".into(),
            Kind::Install => "OpenVIBES is installed".into(),
            Kind::Ca { accept: false } => "Request made".into(),
            Kind::Ca { accept: true } => "Certificates added".into(),
            Kind::Ports { done, .. } => done.clone(),
            Kind::Names { done, .. } | Kind::Proxy { done } => done.clone(),
            Kind::Replace { done } | Kind::ConsoleCert { done, .. } => done.clone(),
            Kind::Os(OsAction::Check) => "Checked".into(),
            Kind::Os(OsAction::Update { packages, .. }) => format!("{packages} packages updated"),
            Kind::Os(OsAction::Restart) => "Restart started".into(),
            Kind::Os(OsAction::PowerOff) => "Shutting down".into(),
            Kind::Net(NetAction::Apply { host: true }) => {
                "Network settings and host name applied".into()
            }
            Kind::Net(NetAction::Apply { host: false }) => "Network settings applied".into(),
            Kind::Net(NetAction::Keep) => "Settings kept".into(),
            Kind::Net(NetAction::Revert) => "The old settings are back".into(),
            Kind::Time => "Time settings applied".into(),
            Kind::Ssh => "SSH sign-in changed".into(),
            Kind::Updates => "The updates are changed".into(),
            Kind::Account { done } => done.clone(),
            Kind::LoginPassword => "Password changed".into(),
        }
    }
    pub fn stopped(&self) -> String {
        match self {
            Kind::Update { .. } => "The update stopped".into(),
            Kind::Backup { .. } => "The backup failed".into(),
            Kind::Check => "The check failed".into(),
            Kind::Fix => "The repair stopped".into(),
            Kind::Uninstall { reset: true, .. } => "The reset stopped".into(),
            Kind::Uninstall { .. } => "The uninstall stopped".into(),
            Kind::Report => "The database could not be read".into(),
            Kind::Release => "GitHub cannot be reached".into(),
            Kind::SignIn => "The reset failed".into(),
            Kind::SsoOff => "Single sign-on is still as it was".into(),
            Kind::PasswordsOn => "Password sign-in is still as it was".into(),
            Kind::TwoStepReset => "The admin's two-step sign-in is as it was".into(),
            Kind::Shell => "The shell did not open".into(),
            Kind::Install => "The install stopped".into(),
            Kind::Ca { accept: false } => "The request failed".into(),
            Kind::Ca { accept: true } => "The certificates were refused".into(),
            Kind::Ports { .. } => "The move stopped".into(),
            Kind::Names { .. } | Kind::Proxy { .. } => "The change stopped".into(),
            Kind::Replace { .. } => "The replacement stopped".into(),
            Kind::ConsoleCert { .. } => "The console's certificate did not change".into(),
            Kind::Os(OsAction::Check) => "The check failed".into(),
            Kind::Os(OsAction::Update { .. }) => "The update stopped".into(),
            Kind::Os(OsAction::Restart) => "The restart failed".into(),
            Kind::Os(OsAction::PowerOff) => "The shutdown failed".into(),
            Kind::Net(NetAction::Apply { .. }) => "The change stopped".into(),
            Kind::Net(NetAction::Keep) => "The settings could not be kept".into(),
            Kind::Net(NetAction::Revert) => "The old settings could not be put back".into(),
            Kind::Time => "The time settings were not applied".into(),
            Kind::Ssh => "The SSH change was not applied".into(),
            Kind::Updates => "The updates were not changed".into(),
            Kind::Account { .. } => "The accounts did not change".into(),
            Kind::LoginPassword => "The password was not changed".into(),
        }
    }
    /// The password bar's label (the bar adds the colon): the shell asks
    /// for the same sudo password, as the operator knows it (shellflow.py).
    pub fn password_label(&self) -> &'static str {
        match self {
            Kind::Shell => "Your login password",
            _ => "Your password (sudo)",
        }
    }
    /// What Enter does once the password is typed.
    pub fn verb(&self) -> &'static str {
        match self {
            Kind::Update { .. } => "Update",
            Kind::Backup { .. } => "Back up",
            Kind::Check => "Check",
            Kind::Fix => "Fix",
            Kind::Uninstall { reset: true, .. } => "Reset",
            Kind::Uninstall { .. } => "Uninstall",
            Kind::Report => "Read",
            Kind::Release => "Check",
            Kind::SignIn => "Reset",
            Kind::SsoOff => "Turn off",
            Kind::PasswordsOn => "Turn on",
            Kind::TwoStepReset => "Reset",
            Kind::Shell => "Open",
            Kind::Install => "Install",
            Kind::Ca { accept: false } => "Continue",
            Kind::Ca { accept: true } => "Add",
            Kind::Ports { .. } | Kind::Names { .. } | Kind::Proxy { .. } => "Apply",
            Kind::Replace { .. } => "Replace",
            Kind::ConsoleCert { set: true, .. } => "Use it",
            Kind::ConsoleCert { set: false, .. } => "Go back",
            Kind::Os(OsAction::Check) => "Check",
            Kind::Os(OsAction::Update { .. }) => "Update",
            Kind::Os(OsAction::Restart) => "Restart",
            Kind::Os(OsAction::PowerOff) => "Shut down",
            Kind::Net(NetAction::Apply { .. }) => "Apply",
            Kind::Net(NetAction::Keep) => "Keep",
            Kind::Net(NetAction::Revert) => "Put back",
            Kind::Time | Kind::Ssh | Kind::Updates | Kind::LoginPassword => "Apply",
            Kind::Account { .. } => "Confirm",
        }
    }
}
