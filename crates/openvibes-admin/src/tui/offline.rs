//! Appliance settings › Offline updates, on the appliance (#568; offline.py,
//! approved.md 63): the SFTP drop account. Space turns it on or off, Keys
//! opens the paste box (no keys yet) or the list of keys, Apply runs
//! `drop-set`; once on, the page says where to upload with any SFTP client.

use platform_host::{
    Host,
    drop::{ACCOUNT, DropInfo, DropKey, parse_key},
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum At {
    Account,
    Keys,
    Apply,
}

/// The page's state: what is saved, the choice, the paste box.
#[derive(Debug, Default)]
pub struct OfflinePage {
    pub saved: DropInfo,
    pub on: bool,
    pub keys: Vec<DropKey>,
    /// The paste box's text, while it is open.
    pub paste: Option<String>,
    /// Where to upload, for the Done screen: the address and SSH port.
    pub host: String,
    pub port: u16,
}

impl OfflinePage {
    pub fn rows(&self) -> Vec<At> {
        let mut rows = vec![At::Account];
        if self.on {
            rows.push(At::Keys);
        }
        if self.on || self.saved.on {
            rows.push(At::Apply);
        }
        rows
    }

    fn keys_changed(&self) -> bool {
        self.keys
            .iter()
            .map(|k| &k.line)
            .ne(self.saved.keys.iter().map(|k| &k.line))
    }

    /// Apply's value.
    fn change(&self) -> String {
        match (self.saved.on, self.on) {
            (_, true) if self.keys.is_empty() => "add a key first".into(),
            (false, true) => "1 change: turn it on".into(),
            (true, false) => "1 change: turn it off".into(),
            (true, true) if self.keys_changed() => "1 change: the keys".into(),
            _ => "nothing changed".into(),
        }
    }

    fn changed(&self) -> bool {
        self.saved.on != self.on || (self.on && self.keys_changed())
    }

    /// The `drop-set` arguments.
    fn args(&self) -> Vec<String> {
        let mut args = vec![
            "--on".to_owned(),
            if self.on { "yes" } else { "no" }.to_owned(),
        ];
        for key in self.keys.iter().filter(|_| self.on) {
            args.extend(["--key".to_owned(), key.line.clone()]);
        }
        args
    }

    /// What the paste box's text checks out as.
    fn pasted(&self) -> Option<Result<DropKey, String>> {
        let text = self.paste.as_deref()?.trim();
        if text.is_empty() {
            return None;
        }
        Some(parse_key(text).and_then(|key| {
            if self.keys.iter().any(|k| k.line == key.line) {
                Err("This key is already on the list".into())
            } else {
                Ok(key)
            }
        }))
    }
}

const INTRO: [&str; 2] = [
    "Without internet, upload the update file to this appliance over SFTP.",
    "The account can only drop files: no shell, no reading, no listing.",
];

fn drop_run<H: Host>(app: &App<H>) -> Option<&Run> {
    app.run
        .as_ref()
        .filter(|r| matches!(r.work.kind, Kind::Drop))
}

fn tick<H: Host>(app: &App<H>, on: bool) -> Span<'static> {
    let t = &app.theme;
    Span::styled(
        if on { "[x]" } else { "[ ]" },
        if on { t.green() } else { t.dim() },
    )
}

fn row<H: Host>(app: &App<H>, at: At) -> Row {
    let t = &app.theme;
    let page = &app.maint.offline;
    match at {
        At::Account => Row::Entry {
            name: vec![
                Span::raw(if page.saved.on != page.on { "* " } else { "" }),
                tick(app, page.on),
                Span::raw(" SFTP drop account"),
            ],
            value: vec![Span::raw(if page.on { ACCOUNT } else { "off" })],
        },
        At::Keys => {
            let value = match page.keys.as_slice() {
                [] => Span::styled("none yet", t.yellow()),
                [one] => Span::raw(format!("1 · {}", one.name())),
                more => Span::raw(format!("{} keys", more.len())),
            };
            Row::Entry {
                name: vec![Span::raw("Keys")],
                value: vec![value],
            }
        }
        At::Apply => Row::Entry {
            name: vec![Span::raw("Apply")],
            value: vec![Span::styled(page.change(), t.dim())],
        },
    }
}

fn help(at: At) -> &'static str {
    match at {
        At::Account => "Turns on an SFTP account, openvibes-drop, that only takes files.",
        At::Keys => "Keys only, no passwords: paste the public key of whoever uploads.",
        At::Apply => "Turns the account on. Nothing else can sign in with it.",
    }
}

/// The finished run: where to upload, or that it is off.
fn draw_done<H: Host>(frame: &mut Frame, head: &Header, app: &App<H>, run: &Run) {
    let t = &app.theme;
    let page = &app.maint.offline;
    let area = frame::draw(
        frame,
        t,
        head,
        Some("Offline updates"),
        &app.bar(Bar::only(&[("Enter", "Back")])),
    );
    let mut lines = vec![Line::raw("")];
    if page.saved.on {
        lines.extend([
            Line::styled(
                format!("    ✓ The SFTP drop is on{}", run.took()),
                t.green(),
            ),
            Line::raw(""),
            Line::raw("    Upload the update file with any SFTP client (FileZilla, WinSCP):"),
            Line::from(vec![
                Span::raw("      "),
                Span::styled("Host", t.bold()),
                Span::raw(format!(" {} · ", page.host)),
                Span::styled("port", t.bold()),
                Span::raw(format!(" {} · ", page.port)),
                Span::styled("user", t.bold()),
                Span::raw(format!(" {ACCOUNT} · your key")),
            ]),
            Line::raw("      Put openvibes-appliance-update-VERSION.tar in the top folder."),
            Line::raw(""),
            Line::styled(
                "    Maintenance › Update OpenVIBES then offers it.",
                t.dim(),
            ),
            Line::styled(
                "    Files left in the drop are deleted after 24 hours.",
                t.dim(),
            ),
        ]);
    } else {
        lines.push(Line::styled(
            format!(
                "    ✓ The SFTP drop is off: its account and uploads are gone{}",
                run.took()
            ),
            t.green(),
        ));
    }
    frame.render_widget(Paragraph::new(lines), area);
}

pub fn draw<H: Host>(frame: &mut Frame, head: &Header, app: &App<H>) {
    if let Some(run) = drop_run(app) {
        if run.ok() {
            return draw_done(frame, head, app, run);
        }
        return draw_run(
            frame,
            head,
            app,
            run,
            "Offline updates",
            "Try again runs it once more.",
        );
    }
    let t = &app.theme;
    let page = &app.maint.offline;
    let rows = page.rows();
    let at = rows.get(app.nav.row).copied().unwrap_or(At::Account);
    let bar = match at {
        At::Keys => Bar::keys(&[("Enter", "Keys")]),
        At::Apply => Bar::keys(&[("Enter", "Apply")]),
        At::Account => Bar::keys(&[("Space", "Select/deselect"), ("Enter", "Confirm")]),
    };
    let area = frame::draw(frame, t, head, Some("Offline updates"), &app.bar(bar));
    let mut lines = vec![
        Line::raw(format!("    {}", INTRO[0])),
        Line::styled(format!("    {}", INTRO[1]), t.dim()),
    ];
    let list_rows: Vec<Row> = rows.iter().map(|r| row(app, *r)).collect();
    let height = u16::try_from(list_rows.len() * 2 + 1).unwrap_or(u16::MAX);
    let mut scroll = app.nav.scroll.get();
    lines.extend(list::lines(
        t,
        &list_rows,
        app.nav.row,
        &mut scroll,
        height,
        26,
    ));
    app.nav.scroll.set(scroll);
    lines.push(Line::raw(""));
    lines.push(Line::styled(format!("    {}", help(at)), t.dim()));
    frame.render_widget(Paragraph::new(lines), area);
}

impl<H: Host> App<H> {
    /// Opens the page: reads the drop again.
    pub(super) fn open_offline(&mut self) {
        self.nav.row = 0;
        if drop_run(self).is_some_and(|r| !r.running()) {
            self.run = None;
        }
        let saved = DropInfo::load(&self.root);
        let (host, port) = self.drop_address();
        self.maint.offline = OfflinePage {
            on: saved.on,
            keys: saved.keys.clone(),
            saved,
            paste: None,
            host,
            port,
        };
    }

    pub(super) fn offline_key(&mut self, key: Key) {
        match self.run_key(&key, |k| matches!(k, Kind::Drop)) {
            Some(true) => return self.open_offline(),
            Some(false) => return,
            None => {}
        }
        let rows = self.maint.offline.rows();
        if self.move_row(&key, rows.len()) {
            return;
        }
        let space = key == Key::Char(' ');
        match rows.get(self.nav.row) {
            Some(At::Account) if space || key == Key::Enter => {
                let page = &mut self.maint.offline;
                page.on = !page.on;
            }
            Some(At::Keys) if key == Key::Enter => {
                self.nav.go(Screen::OfflineKeys);
                if self.maint.offline.keys.is_empty() {
                    self.maint.offline.paste = Some(String::new());
                }
            }
            Some(At::Apply) if key == Key::Enter => self.ask_offline_apply(),
            _ => {}
        }
    }

    fn ask_offline_apply(&mut self) {
        let page = &self.maint.offline;
        if page.on && page.keys.is_empty() {
            self.outcome = Some((false, "Add a key first".into()));
            return;
        }
        if !page.changed() {
            self.outcome = Some((false, "Nothing changed".into()));
            return;
        }
        if let Some(why) = super::maint::busy(self) {
            self.outcome = Some((false, why));
            return;
        }
        let (text, detail, yes_first) = match (page.saved.on, page.on) {
            (false, true) => ("Turn on the SFTP drop?", "keys only, drop only", true),
            (true, false) => (
                "Turn off the SFTP drop?",
                "its account and uploads go",
                false,
            ),
            _ => ("Change the drop's keys?", "", true),
        };
        self.question = Some((
            Question::Maint {
                text: text.into(),
                detail: detail.into(),
                then: Then::DropApply,
            },
            yes_first,
        ));
    }

    pub(super) fn drop_apply_yes(&mut self) {
        let args = self.maint.offline.args();
        // The Done screen reads what is now saved.
        self.maint.offline.saved.on = self.maint.offline.on;
        self.begin(Work::new(Kind::Drop, vec![Call::DropSet(args)]), 0);
    }

    /// The paste box takes a bracketed paste whole.
    pub(super) fn offline_takes_paste(&self) -> bool {
        self.nav.screen == Screen::OfflineKeys && self.maint.offline.paste.is_some()
    }

    /// Where the SFTP drop takes uploads: this host's address (the host
    /// name without one) and the SSH port (Setup's, else 22).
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

/// What Help says here.
pub const HELP: &str = "Space turns the drop on or off; Enter opens Keys; Apply asks first.";

#[path = "offline_keys.rs"]
mod keys;
pub use keys::draw_keys;

#[cfg(test)]
#[path = "offline_tests.rs"]
mod tests;
