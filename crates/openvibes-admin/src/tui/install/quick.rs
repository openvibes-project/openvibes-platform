//! Quick install (quick.py, #744 noca1.py): only what OpenVIBES cannot know.
//! The host name and other names are edited in place; everything else is
//! the defaults (OpenVIBES's own CA, never asked: Decision #743; the
//! default ports).

use platform_host::Host;
use ratatui::{Frame, text::Line, widgets::Paragraph};

use super::{Install, Stage, install_help, steps::typed_or};
use crate::tui::{
    app::{App, Key},
    nav::Screen,
    status::wrap,
    ui::{
        bar::Bar,
        frame,
        list::{self, Row},
        logo::Header,
    },
};

const NAMES: [&str; 2] = ["Host name", "Other names"];
const INSTALL: usize = 2;
pub(super) const OTHER_NAMES: &str = "More names browsers may use, comma-separated.";

impl Install {
    fn field(&mut self, row: usize) -> &mut String {
        match row {
            0 => &mut self.hostname,
            _ => &mut self.sans,
        }
    }
}

fn row<H: Host>(app: &App<H>, i: usize) -> Row {
    let install = &app.install;
    let typing = install.editing.is_some() && app.nav.row == i;
    let value = |text: &str, empty: &str| typed_or(text, typing, empty);
    let (name, shown) = match i {
        0 => (NAMES[0], value(&install.hostname, "")),
        1 => (NAMES[1], value(&install.sans, "none")),
        _ => ("Install", "everything else uses the defaults".to_owned()),
    };
    Row::entry(name, &shown)
}

pub(super) fn draw<H: Host>(frame: &mut Frame, head: &Header, app: &App<H>) {
    let t = &app.theme;
    let install = &app.install;
    let bar = match (install.editing.is_some(), app.nav.row) {
        (true, i) => Bar::edit(NAMES[i.min(1)], "type a name", &[("Enter", "Done")]),
        (_, INSTALL) => Bar::keys(&[("Enter", "Install")]),
        _ => Bar::keys(&[("Enter", "Change")]),
    };
    let area = frame::draw(
        frame,
        t,
        head,
        Some("Quick install: only what OpenVIBES cannot know"),
        &app.bar(bar),
    );
    let rows: Vec<Row> = (0..=INSTALL).map(|i| row(app, i)).collect();
    // A flagged field is said under the list, before any help.
    let (text, red) = match install.problem() {
        Some((at, why)) => (format!("✗ {}: {why}", NAMES[at]), true),
        None => match (&install.port_note, app.nav.row) {
            (Some(note), INSTALL) => (note.clone(), false),
            (_, INSTALL..) => (install_help(app.host.needs_password()).to_owned(), false),
            (_, 0) => (app.name_help(), false),
            (_, _) => (OTHER_NAMES.to_owned(), false),
        },
    };
    let style = if red { t.red() } else { t.dim() };
    let said = |text: &str| -> Vec<Line<'static>> {
        let lines = wrap(text, 72, 2).into_iter();
        lines
            .map(|l| Line::styled(format!("    {l}"), style))
            .collect()
    };
    // What DNS says of the host name takes the help's place (#746); a
    // moved port is still said on Install.
    let help = match app.reach_lines().filter(|_| !red) {
        Some(mut lines) => {
            if let (Some(note), INSTALL) = (&install.port_note, app.nav.row) {
                lines.extend(said(note));
            }
            lines
        }
        None => said(&text),
    };
    // Five rows fit above one help line; a second line scrolls the list.
    let room = area.height.saturating_sub(help.len() as u16);
    let mut scroll = app.nav.scroll.get();
    let mut lines = list::lines(t, &rows, app.nav.row, &mut scroll, room, 22);
    app.nav.scroll.set(scroll);
    lines.extend(help);
    frame.render_widget(Paragraph::new(lines), area);
}

impl<H: Host> App<H> {
    pub(super) fn quick_key(&mut self, key: Key) {
        let at = self.nav.row;
        if let Some(was) = self.install.editing.clone() {
            let text = self.install.field(at);
            match key {
                Key::Char(c) if !c.is_control() && text.len() < 253 => {
                    text.push(c.to_ascii_lowercase());
                }
                Key::Backspace => {
                    text.pop();
                }
                Key::ClearLine => text.clear(),
                Key::Enter => self.install.editing = None,
                Key::Esc => {
                    *text = was;
                    self.install.editing = None;
                }
                _ => {}
            }
            return;
        }
        if self.move_row(&key, INSTALL + 1) {
            return;
        }
        match (key, at) {
            (Key::Esc, _) => {
                self.nav.row = 0;
                self.nav.screen = Screen::Install(Stage::Welcome);
            }
            (Key::Enter, 0..INSTALL) => {
                self.install.editing = Some(self.install.field(at).clone());
            }
            // A flagged field is said under the list: nothing starts.
            (Key::Enter, INSTALL) if self.install.problem().is_none() => self.start_install(),
            _ => {}
        }
    }
}
