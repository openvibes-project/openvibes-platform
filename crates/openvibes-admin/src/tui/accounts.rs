//! Accounts, on the appliance (#782; accounts.py, approved.md 71): every
//! administrator and upload account with its keys, Add an account and SSH
//! sign-in. An account's page lists its keys (Enter removes one, asking
//! first), the signed-in account's password, Add a key, and Remove the
//! account for any other. The adding screens are in `accounts_add.rs`.

use platform_host::{
    Host,
    accounts::{Account, Kind as AccountKind, load},
};
use ratatui::{
    Frame,
    text::{Line, Span},
    widgets::Paragraph,
};

use super::{
    app::{App, Key, Question},
    kind::Kind,
    maint::Then,
    nav::Screen,
    network::draw_run,
    run::{Call, Run, Work},
    ui::{
        bar::Bar,
        frame,
        list::{self, Row},
        logo::Header,
    },
};

pub use super::accounts_add::Adding;

/// The Accounts pages' state, read when Accounts opens.
#[derive(Debug, Default)]
pub struct AccountsPage {
    pub all: Vec<Account>,
    /// Who opened the menu (sudo's user).
    pub me: Option<String>,
    /// SSH sign-in's line.
    pub ssh: Option<String>,
    /// Where to upload: the address and SSH port.
    pub host: String,
    pub port: u16,
    /// Add an account, or Add a key, while it is open.
    pub adding: Option<Adding>,
}

impl AccountsPage {
    pub fn account(&self, name: &str) -> Option<&Account> {
        self.all.iter().find(|a| a.name == name)
    }

    fn admins(&self) -> usize {
        self.all
            .iter()
            .filter(|a| a.kind == AccountKind::Admin)
            .count()
    }
}

/// An account page's rows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum At {
    Key(usize),
    Password,
    AddKey,
    Remove,
}

fn rows(page: &AccountsPage, account: &Account) -> Vec<At> {
    let mut rows: Vec<At> = (0..account.keys.len()).map(At::Key).collect();
    let mine = page.me.as_deref() == Some(account.name.as_str());
    if mine && account.password {
        rows.push(At::Password);
    }
    rows.push(At::AddKey);
    let last_admin = account.kind == AccountKind::Admin && page.admins() == 1;
    if !mine && !last_admin {
        rows.push(At::Remove);
    }
    rows
}

/// `2026-12-05` as `5 Dec`.
pub(super) fn short_day(day: &str) -> String {
    chrono::NaiveDate::parse_from_str(day, "%Y-%m-%d")
        .map_or_else(|_| day.to_owned(), |d| d.format("%-d %b").to_string())
}

pub(super) fn account_run<H: Host>(app: &App<H>) -> Option<&Run> {
    app.run
        .as_ref()
        .filter(|r| matches!(r.work.kind, Kind::Account { .. }))
}

/// The list's entries: every account, then Add an account and SSH sign-in.
fn list_rows<H: Host>(app: &App<H>) -> Vec<Row> {
    let page = &app.maint.accounts;
    let mut rows: Vec<Row> = page
        .all
        .iter()
        .map(|a| Row::entry(&a.name, &a.summary()))
        .collect();
    rows.push(Row::entry("Add an account", "administrator or upload"));
    rows.push(Row::entry(
        "SSH sign-in",
        page.ssh.as_deref().unwrap_or("no sshd"),
    ));
    rows
}

pub fn draw<H: Host>(frame: &mut Frame, head: &Header, app: &App<H>) {
    let t = &app.theme;
    let bar = app.bar(Bar::keys(&[("Enter", "Open")]));
    let area = frame::draw(frame, t, head, Some("Accounts"), &bar);
    let mut scroll = app.nav.scroll.get();
    let lines = list::lines(
        t,
        &list_rows(app),
        app.nav.row,
        &mut scroll,
        area.height,
        16,
    );
    app.nav.scroll.set(scroll);
    frame.render_widget(Paragraph::new(lines), area);
}

pub fn draw_account<H: Host>(frame: &mut Frame, head: &Header, app: &App<H>, name: &str) {
    let t = &app.theme;
    let page = &app.maint.accounts;
    if let Some(run) = account_run(app) {
        return draw_run(frame, head, app, run, name, "Try again runs it once more.");
    }
    let Some(account) = page.account(name) else {
        let area = frame::draw(frame, t, head, Some(name), &app.bar(Bar::act(&[])));
        let lines = vec![Line::styled(
            format!("    {name} is no longer an account here."),
            t.yellow(),
        )];
        return frame.render_widget(Paragraph::new(lines), area);
    };
    let all = rows(page, account);
    let at = all.get(app.nav.row).copied();
    let bar = match at {
        Some(At::Key(_)) => Bar::keys(&[("Enter", "Remove this key")]),
        Some(At::Password) => Bar::keys(&[("Enter", "Change it")]),
        Some(At::AddKey) => Bar::keys(&[("Enter", "Add a key")]),
        _ => Bar::keys(&[("Enter", "Remove the account")]),
    };
    let kind = match account.kind {
        AccountKind::Admin => "administrator",
        AccountKind::Upload => "upload",
    };
    let title = format!("{name} · {kind}");
    let area = frame::draw(frame, t, head, Some(&title), &app.bar(bar));
    let list_rows: Vec<Row> = all
        .iter()
        .map(|r| match r {
            At::Key(i) => {
                let k = &account.keys[*i];
                let added = k
                    .added
                    .as_deref()
                    .map(|d| format!(" · added {}", short_day(d)));
                Row::entry(
                    "Key",
                    &format!("{} · {}{}", k.kind, k.name(), added.unwrap_or_default()),
                )
            }
            At::Password => Row::entry("Password", "set · change it"),
            At::AddKey => Row::entry("Add a key", "paste one, or generate one"),
            At::Remove => Row::entry("Remove the account", ""),
        })
        .collect();
    let mut notes: Vec<String> = Vec::new();
    if account.kind == AccountKind::Upload {
        notes.push("SFTP only, into the upload folder: no shell, no reading, no listing.".into());
        notes.push(format!(
            "Upload with any SFTP client: {name} @ {}, port {}.",
            page.host, page.port
        ));
    } else if page.me.as_deref() == Some(name) {
        notes.push(format!(
            "You are signed in as {name}: it cannot be removed here."
        ));
    } else if page.admins() == 1 {
        notes.push("The last administrator cannot be removed.".into());
    }
    let height = area
        .height
        .saturating_sub(u16::try_from(notes.len() + 1).unwrap_or(0));
    let mut scroll = app.nav.scroll.get();
    let mut lines = list::lines(t, &list_rows, app.nav.row, &mut scroll, height, 20);
    app.nav.scroll.set(scroll);
    lines.push(Line::raw(""));
    lines.extend(
        notes
            .into_iter()
            .map(|n| Line::from(Span::styled(format!("    {n}"), t.dim()))),
    );
    frame.render_widget(Paragraph::new(lines), area);
}

impl<H: Host> App<H> {
    /// Opens Accounts, or reads it again after a change.
    pub(super) fn open_accounts(&mut self) {
        let (host, port) = self.drop_address();
        let ssh = self
            .host
            .ssh_info()
            .map(|i| platform_host::ssh::menu_line(&i));
        let page = &mut self.maint.accounts;
        page.all = load(&self.root);
        page.me = std::env::var("SUDO_USER").ok();
        page.ssh = ssh;
        page.host = host;
        page.port = port;
        if self.nav.screen != Screen::Accounts && !matches!(self.nav.screen, Screen::Account(_)) {
            self.nav.go(Screen::Accounts);
        }
    }

    pub(super) fn accounts_key(&mut self, key: Key) {
        let count = self.maint.accounts.all.len();
        if self.move_row(&key, count + 2) || key != Key::Enter {
            return;
        }
        let row = self.nav.row;
        if row < count {
            let name = self.maint.accounts.all[row].name.clone();
            self.nav.go(Screen::Account(name));
        } else if row == count {
            self.open_adding(None);
        } else {
            self.nav.go(Screen::Ssh);
            self.open_ssh();
        }
    }

    pub(super) fn account_key(&mut self, name: &str, key: Key) {
        match self.run_key(&key, |k| matches!(k, Kind::Account { .. })) {
            Some(true) => {
                self.run = None;
                self.open_accounts();
                if self.maint.accounts.account(name).is_none() {
                    self.back();
                }
                return;
            }
            Some(false) => return,
            None => {}
        }
        let page = &self.maint.accounts;
        let Some(account) = page.account(name).cloned() else {
            return;
        };
        let all = rows(page, &account);
        if self.move_row(&key, all.len()) || key != Key::Enter {
            return;
        }
        let Some(at) = all.get(self.nav.row).copied() else {
            return;
        };
        let ask = |text: String, detail: &str, then| Question::Maint {
            text,
            detail: detail.into(),
            then,
        };
        match at {
            At::Key(_) if account.keys.len() == 1 && !account.password => {
                self.outcome = Some((
                    false,
                    format!("{name} signs in with this key only: remove the account instead"),
                ));
            }
            At::Key(i) => {
                let text = format!("Remove the key {}?", account.keys[i].name());
                self.question = Some((ask(text, "", Then::AccountKeyRemove(i)), false));
            }
            At::Password => {
                self.nav.go(Screen::LoginPassword);
                self.open_login_password();
            }
            At::AddKey => self.open_adding(Some(account)),
            At::Remove => {
                let text = format!("Remove {name}?");
                self.question =
                    Some((ask(text, "its keys go with it", Then::AccountRemove), false));
            }
        }
    }

    /// The account whose page is open.
    fn open_account(&self) -> Option<Account> {
        match &self.nav.screen {
            Screen::Account(name) => self.maint.accounts.account(name).cloned(),
            _ => None,
        }
    }

    pub(super) fn account_key_remove_yes(&mut self, at: usize) {
        let Some(account) = self.open_account() else {
            return;
        };
        let Some(key) = account.keys.get(at) else {
            return;
        };
        let args = vec![
            "--name".into(),
            account.name.clone(),
            "--remove".into(),
            key.line.clone(),
        ];
        let done = format!("The key {} is removed", key.name());
        self.begin(
            Work::new(Kind::Account { done }, vec![Call::AccountKey(args)]),
            0,
        );
    }

    pub(super) fn account_remove_yes(&mut self) {
        let Some(account) = self.open_account() else {
            return;
        };
        let done = format!("{} is removed", account.name);
        self.begin(
            Work::new(
                Kind::Account { done },
                vec![Call::AccountRemove(account.name)],
            ),
            0,
        );
    }
}

impl<H: Host> App<H> {
    /// Where to upload: this host's address (else its name) and SSH port.
    pub(in crate::tui) fn drop_address(&self) -> (String, u16) {
        let host = self
            .host
            .network_info()
            .map(|n| {
                n.now_address
                    .split('/')
                    .next()
                    .unwrap_or_default()
                    .to_owned()
            })
            .filter(|ip| !ip.is_empty())
            .unwrap_or_else(|| self.hostname.clone());
        let port = self
            .host
            .setup_plan()
            .ok()
            .and_then(|text| toml::from_str::<crate::setup::plan::Plan>(&text).ok())
            .map_or(22, |plan| plan.ssh_port);
        (host, port)
    }
}

/// What Help says on the Accounts pages.
pub const HELP: &str =
    "Enter opens an account; on its page Enter removes a key or adds one, asking first.";
