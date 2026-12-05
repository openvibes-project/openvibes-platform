//! The appliance's automatic updates (#675, approved.md 61, Decision
//! #664): what Appliance settings › Updates chooses, kept by the root helper
//! in [`UPDATES_FILE`] so the screens read it without a password. Parsing
//! and checks only; the hourly `auto-update` runs in the helper.

use std::fmt;

/// The choice, `key = value` lines, 0644 root (written by `updates-set`).
/// Absent: the appliance as shipped, [`Updates::default`].
pub const UPDATES_FILE: &str = "/etc/openvibes/updates.toml";

/// Which operating system updates install by themselves.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum OsChoice {
    #[default]
    Security,
    Everything,
    Nothing,
}

impl OsChoice {
    /// The page's words, which Space steps through.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            OsChoice::Security => "security fixes only",
            OsChoice::Everything => "everything",
            OsChoice::Nothing => "none",
        }
    }

    #[must_use]
    pub fn next(self) -> OsChoice {
        match self {
            OsChoice::Security => OsChoice::Everything,
            OsChoice::Everything => OsChoice::Nothing,
            OsChoice::Nothing => OsChoice::Security,
        }
    }

    /// The file's and the helper's word.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            OsChoice::Security => "security",
            OsChoice::Everything => "everything",
            OsChoice::Nothing => "none",
        }
    }

    pub fn parse(word: &str) -> Result<OsChoice, String> {
        match word {
            "security" => Ok(OsChoice::Security),
            "everything" => Ok(OsChoice::Everything),
            "none" => Ok(OsChoice::Nothing),
            _ => Err(format!("{word}: say security, everything or none")),
        }
    }
}

/// When updates may install, every day: minutes after midnight, local
/// time. It may run past midnight (22:00–01:00).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Window {
    pub start: u16,
    pub end: u16,
}

impl Default for Window {
    fn default() -> Self {
        Window {
            start: 3 * 60,
            end: 5 * 60,
        }
    }
}

fn minutes(text: &str) -> Option<u16> {
    let (h, m) = text.trim().split_once(':')?;
    if h.len() != 2 || m.len() != 2 {
        return None;
    }
    let (h, m): (u16, u16) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

impl Window {
    /// `HH:MM–HH:MM` (an en dash or a hyphen), at least an hour long.
    pub fn parse(text: &str) -> Result<Window, String> {
        let bad = || format!("{}: type it as 03:00–05:00", text.trim());
        let (start, end) = text
            .split_once('–')
            .or_else(|| text.split_once('-'))
            .ok_or_else(bad)?;
        let window = Window {
            start: minutes(start).ok_or_else(bad)?,
            end: minutes(end).ok_or_else(bad)?,
        };
        if window.length() < 60 {
            return Err("The window must be at least an hour".into());
        }
        Ok(window)
    }

    /// Its length in minutes; one that ends where it starts is a whole day.
    #[must_use]
    pub fn length(self) -> u16 {
        (self.end + 24 * 60 - self.start - 1) % (24 * 60) + 1
    }

    /// Is `minute` (after midnight) inside it?
    #[must_use]
    pub fn contains(self, minute: u16) -> bool {
        (minute + 24 * 60 - self.start) % (24 * 60) < self.length()
    }
}

impl fmt::Display for Window {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hm = |m: u16| format!("{:02}:{:02}", m / 60, m % 60);
        write!(f, "{}–{}", hm(self.start), hm(self.end))
    }
}

/// Appliance settings › Updates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Updates {
    /// New OpenVIBES releases: backed up first, then installed.
    pub releases: bool,
    pub os: OsChoice,
    pub window: Window,
    /// A restart when an update needs one, inside the window only.
    pub restart: bool,
}

impl Default for Updates {
    /// As the appliance comes: both on, security fixes only, 03:00–05:00.
    fn default() -> Self {
        Updates {
            releases: true,
            os: OsChoice::Security,
            window: Window::default(),
            restart: true,
        }
    }
}

impl Updates {
    /// The file's text; a value it cannot read keeps the default.
    #[must_use]
    pub fn parse(text: &str) -> Updates {
        let mut out = Updates::default();
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim().trim_matches('"');
            match key.trim() {
                "releases" => out.releases = value != "false",
                "restart" => out.restart = value != "false",
                "os" => out.os = OsChoice::parse(value).unwrap_or_default(),
                "window" => out.window = Window::parse(value).unwrap_or_default(),
                _ => {}
            }
        }
        out
    }

    /// From `root` (`/` on a host); the default when there is no file.
    #[must_use]
    pub fn load(root: &std::path::Path) -> Updates {
        std::fs::read_to_string(root.join(UPDATES_FILE.trim_start_matches('/')))
            .map(|text| Updates::parse(&text))
            .unwrap_or_default()
    }

    #[must_use]
    pub fn encode(&self) -> String {
        format!(
            "# Appliance settings › Updates (openvibes-admin).\nreleases = {}\nos = \"{}\"\nwindow = \"{}\"\nrestart = {}\n",
            self.releases,
            self.os.word(),
            self.window,
            self.restart
        )
    }

    /// Appliance settings' line for the entry.
    #[must_use]
    pub fn menu_line(&self) -> String {
        let what = match (self.releases, self.os) {
            (true, OsChoice::Security) => "OpenVIBES and security fixes",
            (true, OsChoice::Everything) => "OpenVIBES and every OS update",
            (true, OsChoice::Nothing) => "OpenVIBES releases only",
            (false, OsChoice::Security) => "security fixes only",
            (false, OsChoice::Everything) => "every OS update",
            (false, OsChoice::Nothing) => return "off".into(),
        };
        format!("{what} · {}", self.window)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_is_typed_as_shown_and_at_least_an_hour() {
        let w = Window::parse("02:00–04:00").unwrap();
        assert_eq!(
            (w.start, w.end, w.to_string()),
            (120, 240, "02:00–04:00".into())
        );
        assert_eq!(Window::parse("02:00-04:00"), Ok(w));
        assert!(Window::parse("02:00–02:30").is_err());
        assert!(Window::parse("2:00–04:00").is_err());
        assert!(Window::parse("25:00–04:00").is_err());
        assert!(Window::parse("tonight").is_err());
    }

    #[test]
    fn a_window_may_run_past_midnight() {
        let w = Window::parse("23:00–01:00").unwrap();
        assert_eq!(w.length(), 120);
        assert!(w.contains(23 * 60) && w.contains(30) && !w.contains(60) && !w.contains(22 * 60));
        let w = Window::default();
        assert!(w.contains(180) && w.contains(299) && !w.contains(300) && !w.contains(179));
    }

    #[test]
    fn the_file_round_trips_and_defaults_fill_the_gaps() {
        assert_eq!(Updates::parse(""), Updates::default());
        let mine = Updates {
            releases: false,
            os: OsChoice::Everything,
            window: Window::parse("01:30–04:00").unwrap(),
            restart: false,
        };
        assert_eq!(Updates::parse(&mine.encode()), mine);
        assert_eq!(Updates::parse("os = \"bogus\"\n").os, OsChoice::Security);
    }

    #[test]
    fn the_menu_line_says_what_updates_and_when() {
        assert_eq!(
            Updates::default().menu_line(),
            "OpenVIBES and security fixes · 03:00–05:00"
        );
        let off = Updates {
            releases: false,
            os: OsChoice::Nothing,
            ..Updates::default()
        };
        assert_eq!(off.menu_line(), "off");
    }
}
