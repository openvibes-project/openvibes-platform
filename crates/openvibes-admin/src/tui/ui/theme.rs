//! Colours, styles and glyphs every screen shares. Colour follows
//! no-color.org (`NO_COLOR` set and not empty: none); bold, dim and
//! reversed stay, so a highlight is still visible without colour. On the
//! Linux console (`TERM=linux`, the appliance's own screen) the colours go
//! in its 16-colour palette and the glyphs its font lacks are swapped
//! (#763), as the appliance installer does (`openvibes_look.py`).

use std::ffi::OsStr;

use ratatui::style::{Color, Modifier, Style};

/// The brand teal (middle of the brand gradient).
pub const TEAL: Color = Color::Rgb(0x36, 0xb9, 0xe0);
const HIGHLIGHT: Color = Color::Rgb(0x1f, 0x3a, 0x4a);
const KEY: Color = Color::Rgb(0x30, 0x36, 0x3d);

/// The console's palette slots and the colours put in them: 4 is the
/// highlight, 5 a key's button, 6 the teal, 8 what dim text is drawn in.
const PALETTE: [(u8, &str); 10] = [
    (1, "f85149"),
    (2, "3fb950"),
    (3, "d29922"),
    (4, "1f3a4a"),
    (5, "30363d"),
    (6, "36b9e0"),
    (7, "c9d1d9"),
    (8, "8b949e"),
    (14, "36b9e0"),
    (15, "f0f6fc"),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Theme {
    pub color: bool,
    /// The Linux text console: its font has no ⭡⭣▸▲○, and it turns RGB
    /// colours into its 16.
    pub console: bool,
}

impl Theme {
    pub fn from_env() -> Self {
        Self::new(
            std::env::var_os("NO_COLOR").as_deref(),
            std::env::var("TERM").ok().as_deref(),
        )
    }

    pub fn new(no_color: Option<&OsStr>, term: Option<&str>) -> Self {
        Self {
            color: no_color.is_none_or(OsStr::is_empty),
            console: term == Some("linux"),
        }
    }

    /// What puts the TUI's colours in the console's palette; nothing
    /// elsewhere or without colour.
    pub fn palette(&self) -> String {
        if !(self.console && self.color) {
            return String::new();
        }
        PALETTE
            .iter()
            .map(|(slot, rgb)| format!("\x1b]P{slot:X}{rgb}"))
            .collect()
    }

    /// What gives the console its own palette back.
    pub fn palette_reset(&self) -> &'static str {
        if self.console { "\x1b]R" } else { "" }
    }

    /// Puts the palette in on the console.
    pub fn set_palette(&self) {
        use std::io::Write;
        let mut out = std::io::stdout();
        let _ = out
            .write_all(self.palette().as_bytes())
            .and_then(|()| out.flush());
    }

    /// Gives the console its own palette back.
    pub fn reset_palette(&self) {
        use std::io::Write;
        let mut out = std::io::stdout();
        let _ = out
            .write_all(self.palette_reset().as_bytes())
            .and_then(|()| out.flush());
    }

    /// `rgb`, or on the console the palette slot that holds it.
    fn rgb(&self, rgb: Color, slot: u8) -> Color {
        if self.console {
            Color::Indexed(slot)
        } else {
            rgb
        }
    }

    fn fg(&self, color: Color) -> Style {
        if self.color {
            Style::new().fg(color)
        } else {
            Style::new()
        }
    }

    /// The highlighted row's mark.
    pub fn mark(&self) -> &'static str {
        if self.console { "»" } else { "▸" }
    }
    /// A warning's mark.
    pub fn warn(&self) -> &'static str {
        if self.console { "!" } else { "▲" }
    }
    /// The spinner's frame for `tick`: on the console a bar sweeping across
    /// four cells (the font has no braille).
    pub fn spinner(&self, tick: usize) -> &'static str {
        const CONSOLE: [&str; 7] = ["█░░░", "▓█░░", "▒▓█░", "░▒▓█", "░░█▓", "░█▓▒", "█▓▒░"];
        if self.console {
            CONSOLE[tick % CONSOLE.len()]
        } else {
            super::bar::SPINNER[tick % super::bar::SPINNER.len()]
        }
    }
    /// What follows a one-cell mark in a list of steps, so its titles
    /// line up with the spinner's.
    pub fn pad(&self) -> &'static str {
        if self.console { "   " } else { "" }
    }
    /// The cursor after typed text.
    pub fn cursor(&self) -> &'static str {
        if self.console { "█" } else { "▏" }
    }
    /// A step still to come.
    pub fn ahead(&self) -> &'static str {
        if self.console { "•" } else { "○" }
    }

    pub fn white(&self) -> Style {
        self.fg(Color::White).add_modifier(Modifier::BOLD)
    }
    pub fn teal(&self) -> Style {
        self.fg(self.rgb(TEAL, 6)).add_modifier(Modifier::BOLD)
    }
    /// The header rule and box lines.
    pub fn rule(&self) -> Style {
        self.fg(self.rgb(TEAL, 6))
    }
    pub fn dim(&self) -> Style {
        Style::new().add_modifier(Modifier::DIM)
    }
    pub fn bold(&self) -> Style {
        Style::new().add_modifier(Modifier::BOLD)
    }
    pub fn green(&self) -> Style {
        self.fg(Color::Green)
    }
    pub fn yellow(&self) -> Style {
        self.fg(Color::Yellow)
    }
    pub fn red(&self) -> Style {
        self.fg(Color::Red)
    }
    /// The highlighted row.
    pub fn highlight(&self) -> Style {
        if self.color {
            Style::new().bg(self.rgb(HIGHLIGHT, 4)).fg(Color::White)
        } else {
            Style::new().add_modifier(Modifier::REVERSED)
        }
    }
    /// A key shown as a button.
    pub fn key(&self) -> Style {
        if self.color {
            Style::new()
                .bg(self.rgb(KEY, 5))
                .fg(Color::White)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::new().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        }
    }

    pub fn up_down(&self) -> &'static str {
        if self.console { "↑↓" } else { "⭡⭣" }
    }
    pub fn left_right(&self) -> &'static str {
        if self.console { "←→" } else { "⭠⭢" }
    }
    pub fn up(&self) -> &'static str {
        if self.console { "↑" } else { "⭡" }
    }
    pub fn down(&self) -> &'static str {
        if self.console { "↓" } else { "⭣" }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use ratatui::style::{Color, Modifier};

    use super::*;

    #[test]
    fn arrows_are_plain_on_the_linux_console() {
        let fancy = Theme::new(None, Some("xterm-256color"));
        assert_eq!((fancy.up_down(), fancy.left_right()), ("⭡⭣", "⭠⭢"));
        let console = Theme::new(None, Some("linux"));
        assert_eq!(
            (
                console.up_down(),
                console.left_right(),
                console.up(),
                console.down()
            ),
            ("↑↓", "←→", "↑", "↓")
        );
    }

    #[test]
    fn no_color_keeps_highlight_and_keys_visible_without_colour() {
        let plain = Theme::new(Some(OsStr::new("1")), Some("xterm"));
        assert!(!plain.color);
        assert_eq!(plain.highlight().bg, None);
        assert!(plain.highlight().add_modifier.contains(Modifier::REVERSED));
        assert!(plain.key().add_modifier.contains(Modifier::REVERSED));
        assert_eq!(plain.teal().fg, None);
        let coloured = Theme::new(Some(OsStr::new("")), None);
        assert!(
            coloured.color,
            "an empty NO_COLOR means colour (no-color.org)"
        );
        assert_eq!(coloured.teal().fg, Some(TEAL));
        assert_eq!(coloured.highlight().bg, Some(Color::Rgb(0x1f, 0x3a, 0x4a)));
    }

    #[test]
    fn the_console_gets_its_palette_and_glyphs_it_has() {
        let console = Theme::new(None, Some("linux"));
        assert_eq!(console.highlight().bg, Some(Color::Indexed(4)));
        assert_eq!(console.key().bg, Some(Color::Indexed(5)));
        assert_eq!(console.teal().fg, Some(Color::Indexed(6)));
        assert!(console.palette().starts_with("\x1b]P1f85149\x1b]P23fb950"));
        assert!(console.palette().contains("\x1b]P41f3a4a\x1b]P530363d"));
        assert!(console.palette().ends_with("\x1b]PE36b9e0\x1b]PFf0f6fc"));
        assert_eq!(console.palette_reset(), "\x1b]R");
        assert_eq!(
            (console.mark(), console.warn(), console.ahead()),
            ("»", "!", "•")
        );
        assert_eq!(
            (console.spinner(8), console.cursor(), console.pad()),
            ("▓█░░", "█", "   ")
        );
        let ssh = Theme::new(None, Some("xterm-256color"));
        assert_eq!((ssh.palette(), ssh.palette_reset()), (String::new(), ""));
        assert_eq!((ssh.mark(), ssh.warn(), ssh.ahead()), ("▸", "▲", "○"));
        assert_eq!((ssh.spinner(1), ssh.cursor(), ssh.pad()), ("⠙", "▏", ""));
        let plain = Theme::new(Some(OsStr::new("1")), Some("linux"));
        assert_eq!(plain.palette(), "", "no colour, the console's own palette");
    }
}
