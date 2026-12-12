//! Add an account and Add a key (#782; accounts.py #4–8): the kind, the
//! name (no password field: keys only), then a public key pasted or a key
//! pair generated here. A generated private key is shown once; nothing is
//! made until Enter confirms it was copied. Split from `accounts.rs` (size).

use platform_host::{
    Host,
    accounts::{Account, Kind as AccountKind, check_name},
    drop::{DropKey, parse_key},
};
use ratatui::{
    Frame,
    text::{Line, Span},
    widgets::Paragraph,
};
use zeroize::Zeroizing;

use super::{
    accounts::account_run,
    app::{App, Key},
    kind::Kind,
    nav::Screen,
    network::draw_run,
    run::{Call, Work},
    ui::{
        bar::Bar,
        frame,
        list::{self, Row},
        logo::Header,
    },
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    Kind,
    Name,
    How,
    Paste,
    Shown,
}

/// The adding screens' state. Debug never shows a private key.
pub struct Adding {
    pub stage: Stage,
    pub kind: AccountKind,
    /// The account's name: typed for a new one.
    pub name: String,
    /// Adding a key to this account, not making one.
    pub existing: bool,
    /// The paste box's text.
    pub paste: String,
    /// A generated pair: the public line and the private file, shown once.
    pub pair: Option<(String, Zeroizing<String>)>,
    pub said: Option<String>,
}

impl std::fmt::Debug for Adding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Adding({:?}, {})", self.stage, self.name)
    }
}

impl Adding {
    /// The paste box's key, checked; `None` while it is empty.
    pub fn pasted(&self, have: &[DropKey]) -> Option<Result<DropKey, String>> {
        let text = self.paste.trim();
        if text.is_empty() {
            return None;
        }
        Some(parse_key(text).and_then(|key| {
            if have.iter().any(|k| k.line == key.line) {
                Err("This key is already there".into())
            } else {
                Ok(key)
            }
        }))
    }

    /// The screens type text: the name, the paste box.
    pub fn typing(&self) -> bool {
        matches!(self.stage, Stage::Name | Stage::Paste)
    }
}

fn title(adding: &Adding) -> String {
    match (adding.existing, adding.stage) {
        (true, Stage::Paste) => format!("{} · paste a public key", adding.name),
        (true, Stage::Shown) => format!("{} · private key", adding.name),
        (true, _) => format!("{} · add a key", adding.name),
        (false, Stage::Kind) => "Add an account".into(),
        (false, Stage::Name) => format!("Add an account · {}", word(adding.kind)),
        (false, Stage::How) => format!("{} · first key", adding.name),
        (false, Stage::Paste) => format!("{} · paste a public key", adding.name),
        (false, Stage::Shown) => format!("{} · private key", adding.name),
    }
}

fn word(kind: AccountKind) -> &'static str {
    match kind {
        AccountKind::Admin => "administrator",
        AccountKind::Upload => "upload",
    }
}

const KINDS: [(&str, &str); 2] = [
    ("Administrator", "signs in to this menu over SSH"),
    ("Upload", "SFTP only: drops files into the upload folder"),
];
const HOW: [(&str, &str); 2] = [
    ("Paste a public key", "from the computer that signs in"),
    (
        "Generate a key pair",
        "the private key is shown once, to copy",
    ),
];

pub fn draw<H: Host>(frame: &mut Frame, head: &Header, app: &App<H>) {
    let t = &app.theme;
    let Some(adding) = &app.maint.accounts.adding else {
        return;
    };
    if let Some(run) = account_run(app) {
        return draw_run(
            frame,
            head,
            app,
            run,
            &title(adding),
            "Try again runs it once more.",
        );
    }
    let menu = |items: &[(&str, &str)], width| {
        let rows: Vec<Row> = items.iter().map(|(n, v)| Row::entry(n, v)).collect();
        let mut scroll = app.nav.scroll.get();
        let lines = list::lines(t, &rows, app.nav.row, &mut scroll, 10, width);
        app.nav.scroll.set(scroll);
        lines
    };
    let said = |lines: &mut Vec<Line<'static>>| {
        if let Some(said) = &adding.said {
            lines.push(Line::raw(""));
            lines.push(Line::styled(format!("    ✗ {said}"), t.red()));
        }
    };
    let (bar, mut lines) = match adding.stage {
        Stage::Kind => (Bar::keys(&[("Enter", "Next")]), menu(&KINDS, 16)),
        Stage::How => (Bar::keys(&[("Enter", "Choose")]), menu(&HOW, 22)),
        Stage::Name => {
            let mut lines = vec![
                Line::raw(format!("    Name      {}█", adding.name)),
                Line::raw(""),
                Line::styled(
                    "    Lower-case letters, digits and -. No password: keys only.",
                    t.dim(),
                ),
            ];
            said(&mut lines);
            (Bar::edit("Name", "", &[("Enter", "Next")]), lines)
        }
        Stage::Paste => {
            let have = app
                .maint
                .accounts
                .account(&adding.name)
                .map(|a| a.keys.clone())
                .unwrap_or_default();
            let checked = adding.pasted(&have);
            let enter = if adding.existing {
                "Add the key"
            } else {
                "Add the account"
            };
            let bar = match checked {
                Some(Ok(_)) => Bar::edit("Paste the key", "", &[("Enter", enter)]),
                _ => Bar::edit("Paste the key", "one line", &[]),
            };
            let text = &adding.paste;
            let shown: String = if text.chars().count() > 66 {
                format!("{}…", text.chars().take(65).collect::<String>())
            } else {
                text.clone()
            };
            let mut lines = vec![
                Line::styled(format!("  ┌{}┐", "─".repeat(70)), t.dim()),
                Line::from(vec![
                    Span::styled("  │ ", t.dim()),
                    Span::raw(format!("{shown:<68}")),
                    Span::styled(" │", t.dim()),
                ]),
                Line::styled(format!("  └{}┘", "─".repeat(70)), t.dim()),
                Line::raw(""),
            ];
            lines.push(match checked {
                Some(Ok(key)) => Line::from(vec![
                    Span::styled("    ✓ ", t.green()),
                    Span::raw(format!("{} · {}", key.kind, key.name())),
                ]),
                Some(Err(why)) => Line::styled(format!("    ✗ {why}"), t.red()),
                None => Line::styled("    One line, as in id_ed25519.pub.", t.dim()),
            });
            (bar, lines)
        }
        Stage::Shown => {
            // At the left edge, without a frame: copied as it is shown.
            let mut lines: Vec<Line> = adding
                .pair
                .as_ref()
                .map(|(_, private)| private.lines().map(|l| Line::raw(l.to_owned())).collect())
                .unwrap_or_default();
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "    ▲ Shown once. Copy it into a file on the computer that signs in.",
                t.yellow(),
            ));
            lines.push(Line::styled(
                "    Only the public key stays on the appliance.",
                t.dim(),
            ));
            (Bar::only(&[("Enter", "I have copied it")]), lines)
        }
    };
    if adding.stage == Stage::Kind || adding.stage == Stage::How {
        said(&mut lines);
    }
    let area = frame::draw(frame, t, head, Some(&title(adding)), &app.bar(bar));
    frame.render_widget(Paragraph::new(lines), area);
}

impl<H: Host> App<H> {
    /// Add an account (`None`), or Add a key to `account`.
    pub(super) fn open_adding(&mut self, account: Option<Account>) {
        let adding = match account {
            Some(a) => Adding {
                stage: Stage::How,
                kind: a.kind,
                name: a.name,
                existing: true,
                paste: String::new(),
                pair: None,
                said: None,
            },
            None => Adding {
                stage: Stage::Kind,
                kind: AccountKind::Admin,
                name: String::new(),
                existing: false,
                paste: String::new(),
                pair: None,
                said: None,
            },
        };
        self.maint.accounts.adding = Some(adding);
        self.nav.go(Screen::AccountAdd);
    }

    /// Leaves the adding screens; nothing typed or generated stays.
    pub(super) fn close_adding(&mut self) {
        self.maint.accounts.adding = None;
        self.back();
    }

    pub(super) fn adding_key(&mut self, key: Key) {
        if key == Key::Esc {
            return self.close_adding();
        }
        match self.run_key(&key, |k| matches!(k, Kind::Account { .. })) {
            Some(true) => {
                self.run = None;
                self.maint.accounts.adding = None;
                self.back();
                return self.open_accounts();
            }
            Some(false) => return,
            None => {}
        }
        let Some(stage) = self.maint.accounts.adding.as_ref().map(|a| a.stage) else {
            return;
        };
        match stage {
            Stage::Kind | Stage::How => {
                if self.move_row(&key, 2) || key != Key::Enter {
                    return;
                }
                let row = self.nav.row;
                if stage == Stage::Kind {
                    let a = self.maint.accounts.adding.as_mut().expect("adding");
                    a.kind = if row == 0 {
                        AccountKind::Admin
                    } else {
                        AccountKind::Upload
                    };
                    a.stage = Stage::Name;
                } else if row == 0 {
                    self.maint.accounts.adding.as_mut().expect("adding").stage = Stage::Paste;
                } else {
                    self.generate_pair();
                }
                self.nav.row = 0;
            }
            Stage::Name => self.account_name_key(key),
            Stage::Paste => self.key_paste_key(key),
            Stage::Shown if key == Key::Enter => {
                let line = self
                    .maint
                    .accounts
                    .adding
                    .as_ref()
                    .and_then(|a| a.pair.as_ref())
                    .map(|p| p.0.clone());
                if let Some(line) = line {
                    self.add_key_line(line);
                }
            }
            Stage::Shown => {}
        }
    }

    fn generate_pair(&mut self) {
        let comment = format!(
            "{}@{}",
            self.maint.accounts.adding.as_ref().map_or("", |a| &a.name),
            self.hostname
        );
        let a = self.maint.accounts.adding.as_mut().expect("adding");
        match super::accounts_key::generate(&comment) {
            Ok(pair) => {
                a.pair = Some(pair);
                a.stage = Stage::Shown;
                a.said = None;
            }
            Err(why) => a.said = Some(why),
        }
    }

    fn account_name_key(&mut self, key: Key) {
        let root = self.root.clone();
        let a = self.maint.accounts.adding.as_mut().expect("adding");
        match key {
            Key::Char(c) if a.name.len() < 32 && (c.is_ascii_alphanumeric() || c == '-') => {
                a.name.push(c.to_ascii_lowercase());
                a.said = None;
            }
            Key::Backspace => {
                a.name.pop();
                a.said = None;
            }
            Key::ClearLine => a.name.clear(),
            Key::Enter => match check_name(&root, &a.name) {
                Ok(()) => {
                    a.stage = Stage::How;
                    a.said = None;
                    self.nav.row = 0;
                }
                Err(why) => a.said = Some(why),
            },
            _ => {}
        }
    }

    fn key_paste_key(&mut self, key: Key) {
        let have = {
            let name = self
                .maint
                .accounts
                .adding
                .as_ref()
                .map(|a| a.name.clone())
                .unwrap_or_default();
            self.maint
                .accounts
                .account(&name)
                .map(|a| a.keys.clone())
                .unwrap_or_default()
        };
        let a = self.maint.accounts.adding.as_mut().expect("adding");
        match key {
            Key::Paste(pasted) => a.paste.push_str(pasted.trim()),
            Key::Char(c) if !c.is_control() && a.paste.len() < 16 * 1024 => a.paste.push(c),
            Key::Backspace => {
                a.paste.pop();
            }
            Key::ClearLine => a.paste.clear(),
            Key::Enter => {
                if let Some(Ok(new)) = a.pasted(&have) {
                    self.add_key_line(new.line);
                }
            }
            _ => {}
        }
    }

    /// Runs `account-add` (a new account) or `account-key --add`.
    fn add_key_line(&mut self, line: String) {
        if let Some(why) = super::maint::busy(self) {
            self.outcome = Some((false, why));
            return;
        }
        let Some(a) = &self.maint.accounts.adding else {
            return;
        };
        let (call, done) = if a.existing {
            (
                Call::AccountKey(vec!["--name".into(), a.name.clone(), "--add".into(), line]),
                format!("The key is added to {}", a.name),
            )
        } else {
            let args = vec![
                "--kind".into(),
                a.kind.word().into(),
                "--name".into(),
                a.name.clone(),
                "--key".into(),
                line,
            ];
            (Call::AccountAdd(args), format!("{} is added", a.name))
        };
        // The private key has done its job: it leaves memory now.
        if let Some(a) = self.maint.accounts.adding.as_mut() {
            a.pair = None;
        }
        self.begin(Work::new(Kind::Account { done }, vec![call]), 0);
    }

    /// The paste box takes a bracketed paste whole.
    pub(super) fn adding_takes_paste(&self) -> bool {
        self.nav.screen == Screen::AccountAdd
            && self
                .maint
                .accounts
                .adding
                .as_ref()
                .is_some_and(|a| a.stage == Stage::Paste)
    }
}
