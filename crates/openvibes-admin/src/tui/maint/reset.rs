//! The appliance's Reset (#667, reset.py, approved.md 62): what the
//! Uninstall page shows and does differently there. The page itself is
//! `uninstall.rs`; the helper's `--reset` keeps the appliance.

use std::path::Path;

use platform_host::Host;
use ratatui::text::{Line, Span};

use super::{human, uninstall::Choice};
use crate::tui::{
    app::App,
    install::{Install, Stage, fields::propose_ports},
    nav::{Nav, Screen},
    ui::{list::Row, theme::Theme},
};

/// The run's steps: Uninstall's, without the tool's own removal.
pub(super) const STEPS: [&str; 5] = [
    "Database backup",
    "Stop and disable services",
    "Close firewall ports",
    "Remove the platform's packages",
    "Delete the data and settings",
];

/// What goes and what stays, above the rows (the list's top line is
/// the empty one under them).
pub(super) fn what(t: &Theme) -> Vec<Line<'static>> {
    vec![
        Line::raw(""),
        Line::raw("    Deletes findings, alarms, cases, users, certificates, keys, settings."),
        Line::styled(
            "    Stays: this menu, its accounts, the appliance settings, the packages.",
            t.dim(),
        ),
    ]
}

pub(super) fn delete_old_row<H: Host>(app: &App<H>) -> Row {
    let t = &app.theme;
    let mark = if app.maint.delete_old {
        Span::styled("[x]", t.green())
    } else {
        Span::raw("[ ]")
    };
    let value = match &app.maint.old_backups {
        Some((folder, 0, _)) => format!("none in {folder}"),
        Some((folder, n, bytes)) => format!("{n} in {folder} · {}", human(*bytes)),
        None => String::new(),
    };
    Row::Entry {
        name: vec![mark, Span::raw(" Delete old backups")],
        value: vec![Span::styled(value, t.dim())],
    }
}

/// Reset's own help lines; `None` where Uninstall's fit.
pub(super) fn help(choice: Choice) -> Option<&'static str> {
    match choice {
        Choice::DeleteOld => {
            Some("Off: they stay, for a restore. The backup made now always stays.")
        }
        Choice::Go | Choice::Keep | Choice::Everything => {
            Some("Setup opens next and installs from the disk, no internet needed.")
        }
        Choice::First | Choice::Folder | Choice::Confirm => None,
    }
}

/// The backups `openvibes-*.dump` directly in `dir`: how many, and their
/// bytes with their roles files. Files only, as the helper deletes.
fn count(dir: &Path) -> (usize, u64) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut out = (0, 0);
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(meta) = entry.path().symlink_metadata() else {
            continue;
        };
        if !meta.is_file() || !name.starts_with("openvibes-") {
            continue;
        }
        if name.ends_with(".dump") {
            out.0 += 1;
            out.1 += meta.len();
        } else if name.ends_with(".dump.roles.sql") {
            out.1 += meta.len();
        }
    }
    out
}

impl<H: Host> App<H> {
    /// The folder Delete old backups clears: the backup's, else the one
    /// remembered. Read again only when it changes (a key, never a frame).
    pub(super) fn read_old_backups(&mut self) {
        let folder = if self.maint.first {
            Some(
                self.maint
                    .folder
                    .text
                    .trim()
                    .trim_end_matches('/')
                    .to_owned(),
            )
            .filter(|f| f.starts_with('/'))
        } else {
            self.maint.memory.folder.clone()
        };
        let Some(folder) = folder else {
            self.maint.old_backups = None;
            return;
        };
        if self
            .maint
            .old_backups
            .as_ref()
            .is_some_and(|(f, ..)| *f == folder)
        {
            return;
        }
        let (n, bytes) = count(&self.root.join(folder.trim_start_matches('/')));
        self.maint.old_backups = Some((folder, n, bytes));
    }

    /// Enter once reset: Setup from the start, as after the install.
    pub(super) fn open_setup_after_reset(&mut self) {
        self.run = None;
        self.maint = super::Maint::default();
        let home = self.install.home.clone();
        self.install = Install::new(self.hostname.clone(), home);
        self.install.port_note = propose_ports(&self.host, &mut self.install, |_| false);
        self.nav = Nav::new(Screen::Install(Stage::Welcome));
        self.refresh();
        self.files_changed();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_backups_count() {
        let dir = std::env::temp_dir().join(format!("ov-reset-count-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("openvibes-dir.dump")).unwrap();
        for (name, text) in [
            ("openvibes-0.3.1-2026-11-01-1000.dump", "12345"),
            ("openvibes-0.3.1-2026-11-01-1000.dump.roles.sql", "123"),
            ("notes.txt", "mine"),
        ] {
            std::fs::write(dir.join(name), text).unwrap();
        }
        assert_eq!(super::count(&dir), (1, 8));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
