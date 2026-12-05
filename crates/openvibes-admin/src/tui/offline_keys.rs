//! Offline updates › Keys (#568, offline.py #4, #8): the paste box when
//! there is no key yet, else the list with Add a key last. Split from
//! `offline.rs` (size).

use platform_host::Host;
use ratatui::{
    Frame,
    text::{Line, Span},
    widgets::Paragraph,
};

use crate::tui::{
    app::{App, Key, Question},
    maint::Then,
    ui::{
        bar::Bar,
        frame,
        list::{self, Row},
        logo::Header,
    },
};

/// Keys: the paste box, or the list with Add a key last.
pub fn draw_keys<H: Host>(frame: &mut Frame, head: &Header, app: &App<H>) {
    let t = &app.theme;
    let page = &app.maint.offline;
    if let Some(text) = &page.paste {
        let bar = match page.pasted() {
            Some(Ok(_)) => Bar::edit("Paste the key", "", &[("Enter", "Add it")]),
            _ => Bar::edit("Paste the key", "one line", &[]),
        };
        let area = frame::draw(frame, t, head, Some("Add a public key"), &app.bar(bar));
        let shown: String = text.chars().take(66).collect();
        let shown = if text.chars().count() > 66 {
            format!("{}…", shown.chars().take(65).collect::<String>())
        } else {
            shown
        };
        let mut lines = vec![
            Line::styled(
                "    One line, as in id_ed25519.pub. Whoever has its private key can upload.",
                t.dim(),
            ),
            Line::raw(""),
            Line::styled(format!("  ┌{}┐", "─".repeat(70)), t.dim()),
            Line::from(vec![
                Span::styled("  │ ", t.dim()),
                Span::raw(format!("{shown:<68}")),
                Span::styled(" │", t.dim()),
            ]),
            Line::styled(format!("  └{}┘", "─".repeat(70)), t.dim()),
            Line::raw(""),
        ];
        lines.push(match page.pasted() {
            Some(Ok(key)) => Line::from(vec![
                Span::styled("    ✓ ", t.green()),
                Span::raw(format!("{} · {}", key.kind, key.name())),
            ]),
            Some(Err(why)) => Line::styled(format!("    ✗ {why}"), t.red()),
            None => Line::raw(""),
        });
        return frame.render_widget(Paragraph::new(lines), area);
    }
    let bar = if app.nav.row < page.keys.len() {
        Bar::keys(&[("Enter", "Remove")])
    } else {
        Bar::keys(&[("Enter", "Add a key")])
    };
    let area = frame::draw(frame, t, head, Some("Keys"), &app.bar(bar));
    let mut rows: Vec<Row> = page
        .keys
        .iter()
        .map(|k| {
            let value = match &k.added {
                Some(day) => format!("{} · added {}", k.kind, short_day(day)),
                None => format!("{} · to be added", k.kind),
            };
            Row::entry(k.name(), &value)
        })
        .collect();
    rows.push(Row::entry("Add a key", "paste one more"));
    let mut scroll = app.nav.scroll.get();
    let height = area.height.saturating_sub(2);
    let mut lines = list::lines(t, &rows, app.nav.row, &mut scroll, height, 26);
    app.nav.scroll.set(scroll);
    lines.push(Line::raw(""));
    lines.push(Line::styled(
        "    Enter on a key removes it (asks first).",
        t.dim(),
    ));
    frame.render_widget(Paragraph::new(lines), area);
}

/// `2026-12-05` as `5 Dec`.
fn short_day(day: &str) -> String {
    chrono::NaiveDate::parse_from_str(day, "%Y-%m-%d")
        .map_or_else(|_| day.to_owned(), |d| d.format("%-d %b").to_string())
}

impl<H: Host> App<H> {
    pub(in crate::tui) fn offline_keys_key(&mut self, key: Key) {
        if self.maint.offline.paste.is_some() {
            return self.offline_paste_key(key);
        }
        let count = self.maint.offline.keys.len();
        if self.move_row(&key, count + 1) || key != Key::Enter {
            return;
        }
        if self.nav.row == count {
            self.maint.offline.paste = Some(String::new());
            return;
        }
        let name = self.maint.offline.keys[self.nav.row].name().to_owned();
        self.question = Some((
            Question::Maint {
                text: format!("Remove the key {name}?"),
                detail: String::new(),
                then: Then::DropKeyRemove(self.nav.row),
            },
            false,
        ));
    }

    fn offline_paste_key(&mut self, key: Key) {
        let page = &mut self.maint.offline;
        let Some(text) = page.paste.as_mut() else {
            return;
        };
        match key {
            Key::Paste(pasted) => text.push_str(pasted.trim()),
            Key::Char(c) if !c.is_control() && text.len() < 16 * 1024 => text.push(c),
            Key::Backspace => {
                text.pop();
            }
            Key::ClearLine => text.clear(),
            Key::Esc => {
                page.paste = None;
                if page.keys.is_empty() {
                    self.back();
                }
            }
            Key::Enter => {
                if let Some(Ok(new)) = page.pasted() {
                    page.keys.push(new);
                    page.paste = None;
                    // Back to the page, on Apply.
                    self.back();
                    self.nav.row = self.maint.offline.rows().len().saturating_sub(1);
                }
            }
            _ => {}
        }
    }

    /// Yes to removing a key: it goes from the choice; Apply saves it.
    pub(in crate::tui) fn drop_key_remove_yes(&mut self, at: usize) {
        let page = &mut self.maint.offline;
        if at < page.keys.len() {
            page.keys.remove(at);
        }
        self.nav.row = self.nav.row.min(page.keys.len());
    }
}
