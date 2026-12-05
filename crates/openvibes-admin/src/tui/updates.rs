//! Appliance settings › Updates, on the appliance (#675; updates.py #3 to
//! #6, approved.md 61): new OpenVIBES releases, the operating system's
//! updates (security fixes only · everything · none), the window they
//! install in, and a restart when needed. The choice is in
//! `/etc/openvibes/updates.toml`; Apply runs `updates-set`, and the helper's
//! hourly `auto-update` follows it.

use platform_host::{
    Host,
    updates::{Updates, Window},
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
    network::{Edited, draw_run, edit_key},
    run::{Call, Run, Work},
    ui::{
        bar::Bar,
        frame,
        list::{self, Row},
        logo::Header,
    },
};

const RELEASES: usize = 0;
const OS: usize = 1;
const WINDOW: usize = 2;
const RESTART: usize = 3;
const APPLY: usize = 4;

/// The help line under each row.
const HELP: [&str; 5] = [
    "Checked against OpenVIBES' key, backed up first, installed in the window.",
    "Space: security fixes only, everything, or none. From AlmaLinux's mirrors.",
    "When updates may install, every day. Enter types it, as 03:00–05:00.",
    "A new kernel needs a restart; it happens only inside the window.",
    "Checked first: the window must be at least an hour.",
];

/// The page's state: what is saved and the choice made.
#[derive(Debug, Default)]
pub struct UpdatesPage {
    pub saved: Updates,
    pub choice: Updates,
    /// The window as typed, while typing.
    pub typing: Option<String>,
    /// Why the typed window is refused.
    pub said: Option<String>,
    /// The newest release the hourly check saw, for Home.
    pub latest: Option<String>,
}

impl UpdatesPage {
    /// Home's note: when a newer release installs by itself.
    pub fn home_note(&self) -> Option<String> {
        let latest = self.latest.as_deref()?;
        (self.saved.releases
            && crate::setup::appliance_update::newer(latest, env!("CARGO_PKG_VERSION")))
        .then(|| format!("{latest} installs tonight, {}", self.saved.window))
    }
}

impl UpdatesPage {
    /// The changed rows' names, for Apply's value.
    fn changes(&self) -> Vec<&'static str> {
        let (a, b) = (&self.saved, &self.choice);
        [
            (a.releases != b.releases, "OpenVIBES releases"),
            (a.os != b.os, "the operating system"),
            (a.window != b.window, "the window"),
            (a.restart != b.restart, "the restart"),
        ]
        .into_iter()
        .filter_map(|(changed, name)| changed.then_some(name))
        .collect()
    }

    fn changed(&self, row: usize) -> bool {
        let (a, b) = (&self.saved, &self.choice);
        match row {
            RELEASES => a.releases != b.releases,
            OS => a.os != b.os,
            WINDOW => a.window != b.window,
            RESTART => a.restart != b.restart,
            _ => false,
        }
    }

    /// The `updates-set` arguments.
    fn args(&self) -> Vec<String> {
        let c = &self.choice;
        let word = |on: bool| if on { "yes" } else { "no" }.to_owned();
        vec![
            "--releases".into(),
            word(c.releases),
            "--os".into(),
            c.os.word().into(),
            "--window".into(),
            c.window.to_string().replace('–', "-"),
            "--restart".into(),
            word(c.restart),
        ]
    }
}

fn updates_run<H: Host>(app: &App<H>) -> Option<&Run> {
    app.run
        .as_ref()
        .filter(|r| matches!(r.work.kind, Kind::Updates))
}

fn row<H: Host>(app: &App<H>, at: usize) -> Row {
    let t = &app.theme;
    let page = &app.maint.updates;
    let c = &page.choice;
    let star = if page.changed(at) { "* " } else { "" };
    let check = |on: bool, name: &str, value: &str| Row::Entry {
        name: vec![
            Span::raw(star.to_owned()),
            Span::styled(
                if on { "[x]" } else { "[ ]" },
                if on { t.green() } else { t.dim() },
            ),
            Span::raw(format!(" {name}")),
        ],
        value: vec![Span::styled(value.to_owned(), t.dim())],
    };
    let plain = |name: &str, value: String| Row::Entry {
        name: vec![Span::raw(format!("{star}{name}"))],
        value: vec![Span::raw(value)],
    };
    match at {
        RELEASES => check(
            c.releases,
            "New OpenVIBES releases",
            "backed up first, then installed",
        ),
        OS => plain("Operating system", c.os.label().into()),
        WINDOW => plain(
            "Window",
            match &page.typing {
                Some(typed) => format!("{typed}█"),
                None => c.window.to_string(),
            },
        ),
        RESTART => check(c.restart, "Restart when needed", "inside the window only"),
        _ => {
            let changes = page.changes();
            let value = match changes.as_slice() {
                [] => "nothing changed".into(),
                [one] => format!("1 change: {one}"),
                more => format!("{} changes", more.len()),
            };
            Row::Entry {
                name: vec![Span::raw("Apply")],
                value: vec![Span::styled(value, t.dim())],
            }
        }
    }
}

pub fn draw<H: Host>(frame: &mut Frame, head: &Header, app: &App<H>) {
    if let Some(run) = updates_run(app) {
        return draw_run(
            frame,
            head,
            app,
            run,
            "Updates",
            "Try again runs it once more.",
        );
    }
    let t = &app.theme;
    let page = &app.maint.updates;
    let at = app.nav.row;
    let bar = match at {
        WINDOW if page.typing.is_some() => {
            Bar::edit("Window", "type HH:MM–HH:MM", &[("Enter", "Done")])
        }
        WINDOW => Bar::keys(&[("Enter", "Type the window")]),
        OS => Bar::keys(&[("Space", "Change"), ("Enter", "Confirm")]),
        APPLY => Bar::keys(&[("Enter", "Apply")]),
        _ => Bar::keys(&[("Space", "Select/deselect")]),
    };
    let area = frame::draw(frame, t, head, Some("Updates"), &app.bar(bar));
    let rows: Vec<Row> = (0..=APPLY).map(|r| row(app, r)).collect();
    // Every row (two lines each) and the list's hint lines; the help below.
    let height = area
        .height
        .saturating_sub(2)
        .min(u16::try_from(rows.len() * 2 + 2).unwrap_or(u16::MAX));
    let mut scroll = app.nav.scroll.get();
    let mut lines = list::lines(t, &rows, at, &mut scroll, height, 28);
    app.nav.scroll.set(scroll);
    lines.push(Line::raw(""));
    lines.push(match &page.said {
        Some(said) => Line::styled(format!("    {said}"), t.yellow()),
        None => Line::styled(format!("    {}", HELP[at.min(APPLY)]), t.dim()),
    });
    frame.render_widget(Paragraph::new(lines), area);
}

impl<H: Host> App<H> {
    /// Opens the page: reads the saved choice again.
    pub(super) fn open_updates(&mut self) {
        self.nav.row = 0;
        if updates_run(self).is_some_and(|r| !r.running()) {
            self.run = None;
        }
        let saved = Updates::load(&self.root);
        let latest = self.maint.updates.latest.take();
        self.maint.updates = UpdatesPage {
            saved,
            choice: saved,
            typing: None,
            said: None,
            latest,
        };
    }

    fn updates_typed(&mut self, key: Key) {
        let page = &mut self.maint.updates;
        let Some(text) = page.typing.as_mut() else {
            return;
        };
        match edit_key(text, &key) {
            Edited::Typed | Edited::Ignored => {}
            Edited::Cancel => {
                page.typing = None;
                page.said = None;
            }
            Edited::Enter(typed) => match Window::parse(&typed) {
                Ok(window) => {
                    page.choice.window = window;
                    page.typing = None;
                    page.said = None;
                }
                Err(why) => {
                    page.typing = Some(typed);
                    page.said = Some(why);
                }
            },
        }
    }

    pub(super) fn updates_key(&mut self, key: Key) {
        if self.maint.updates.typing.is_some() {
            return self.updates_typed(key);
        }
        match self.run_key(&key, |k| matches!(k, Kind::Updates)) {
            Some(true) => return self.open_updates(),
            Some(false) => return,
            None => {}
        }
        if self.move_row(&key, APPLY + 1) {
            return;
        }
        let space = key == Key::Char(' ');
        let page = &mut self.maint.updates;
        match self.nav.row {
            RELEASES if space || key == Key::Enter => page.choice.releases = !page.choice.releases,
            RESTART if space || key == Key::Enter => page.choice.restart = !page.choice.restart,
            OS if space => page.choice.os = page.choice.os.next(),
            OS if key == Key::Enter => self.nav.row = WINDOW,
            WINDOW if key == Key::Enter => {
                page.typing = Some(page.choice.window.to_string());
            }
            APPLY if key == Key::Enter => self.ask_updates_apply(),
            _ => {}
        }
    }

    fn ask_updates_apply(&mut self) {
        if self.maint.updates.changes().is_empty() {
            self.outcome = Some((false, "Nothing changed".into()));
            return;
        }
        if let Some(why) = super::maint::busy(self) {
            self.outcome = Some((false, why));
            return;
        }
        self.question = Some((
            Question::Maint {
                text: "Change the updates?".into(),
                detail: "from tonight".into(),
                then: Then::UpdatesApply,
            },
            true,
        ));
    }

    pub(super) fn updates_apply_yes(&mut self) {
        let args = self.maint.updates.args();
        self.begin(Work::new(Kind::Updates, vec![Call::UpdatesSet(args)]), 0);
    }
}

/// What Help says here.
pub const HELP_TEXT: &str =
    "Space ticks or changes a row; Enter types the window; Apply asks first.";

#[cfg(test)]
#[path = "updates_tests.rs"]
mod tests;
