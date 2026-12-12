//! A run's steps (spec §2 "Work in progress"): ✓ done, the spinner on the
//! one running (the titles line up with it: on the console it is four cells), ✗ on the one that failed, – skipped (with why), · to come.
//! More steps than room: the leading done ones fold into one line, and
//! the rest is cut with "· N more steps".

use platform_host::StepState;
use ratatui::text::{Line, Span};

use super::theme::Theme;

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

pub fn lines(
    theme: &Theme,
    titles: &[String],
    states: &[Option<StepState>],
    running: Option<usize>,
    tick: usize,
    room: usize,
) -> Vec<Line<'static>> {
    let state = |i: usize| states.get(i).cloned().flatten();
    let pad = theme.pad();
    let row = |i: usize| -> Line<'static> {
        let title = titles[i].clone();
        if running == Some(i) {
            return Line::from(vec![
                Span::raw("    "),
                Span::styled(theme.spinner(tick), theme.teal()),
                Span::raw(" "),
                Span::styled(title, theme.bold()),
            ]);
        }
        match state(i) {
            Some(StepState::Skipped(why)) => {
                Line::styled(format!("    –{pad} {title}  {why}"), theme.dim())
            }
            Some(s) if s.finished() => Line::from(vec![
                Span::raw("    "),
                Span::styled("✓", theme.green()),
                Span::raw(format!("{pad} {title}")),
            ]),
            Some(_) => Line::from(vec![
                Span::raw("    "),
                Span::styled("✗", theme.red()),
                Span::raw(format!("{pad} ")),
                Span::styled(title, theme.bold()),
            ]),
            None => Line::styled(format!("    ·{pad} {title}"), theme.dim()),
        }
    };
    let n = titles.len();
    if n <= room {
        return (0..n).map(row).collect();
    }
    let done = (0..n)
        .take_while(|&i| running != Some(i) && state(i).is_some_and(|s| s.finished()))
        .count();
    let mut out = Vec::new();
    if done > 0 {
        out.push(Line::from(vec![
            Span::raw("    "),
            Span::styled("✓", theme.green()),
            Span::raw(format!("{pad} {} done", plural(done, "step", "steps"))),
        ]));
    }
    let left = room.saturating_sub(out.len());
    if n - done <= left {
        out.extend((done..n).map(row));
    } else {
        let shown = left.saturating_sub(1);
        out.extend((done..done + shown).map(row));
        out.push(Line::styled(
            format!("    ·{pad} {} more steps", n - done - shown),
            theme.dim(),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use platform_host::StepState;

    use super::lines;
    use crate::tui::ui::{logo::text, theme::Theme};

    fn titles(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    #[test]
    fn every_step_shows_its_state() {
        let t = Theme::new(None, Some("xterm"));
        let names = titles(&[
            "Back up",
            "Stop services",
            "Install packages",
            "Update the database",
        ]);
        let states = vec![
            Some(StepState::Skipped("not chosen".into())),
            Some(StepState::Done("ok".into())),
            None,
            None,
        ];
        assert_eq!(
            text(&lines(&t, &names, &states, Some(2), 0, 10)),
            [
                "    – Back up  not chosen",
                "    ✓ Stop services",
                "    ⠋ Install packages",
                "    · Update the database",
            ]
        );
        let failed = vec![
            Some(StepState::Done("ok".into())),
            Some(StepState::Done("ok".into())),
            Some(StepState::Failed("timed out".into())),
            None,
        ];
        assert_eq!(
            text(&lines(&t, &names, &failed, None, 0, 10))[2],
            "    ✗ Install packages"
        );
    }

    #[test]
    fn a_skipped_first_step_folds_with_the_done_ones() {
        let t = Theme::new(None, Some("xterm"));
        let names: Vec<String> = (1..=8).map(|n| format!("Step {n}")).collect();
        let mut states = vec![None; 8];
        states[0] = Some(StepState::Skipped("not chosen".into()));
        for state in states.iter_mut().take(4).skip(1) {
            *state = Some(StepState::Done("ok".into()));
        }
        let out = text(&lines(&t, &names, &states, Some(4), 0, 5));
        assert_eq!(out[0], "    ✓ 4 steps done");
        assert_eq!(out[1], "    ⠋ Step 5");
    }

    #[test]
    fn too_many_steps_fold_the_done_ones_and_count_the_rest() {
        let t = Theme::new(None, Some("xterm"));
        let names: Vec<String> = (1..=14).map(|n| format!("Step {n}")).collect();
        let mut states = vec![None; 14];
        for state in states.iter_mut().take(5) {
            *state = Some(StepState::Done("ok".into()));
        }
        let out = text(&lines(&t, &names, &states, Some(5), 0, 6));
        assert_eq!(out.len(), 6);
        assert_eq!(out[0], "    ✓ 5 steps done");
        assert_eq!(out[1], "    ⠋ Step 6");
        assert_eq!(out[4], "    · Step 9");
        assert_eq!(out[5], "    · 5 more steps");
    }
}
