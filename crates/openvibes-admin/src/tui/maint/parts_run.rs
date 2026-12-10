//! The run screen of Maintenance › Optional parts: the step rows, then the
//! result or what failed. Split from
//! `parts.rs` (size).

use platform_host::{Host, StepState};
use ratatui::{Frame, text::Line, widgets::Paragraph};

use super::{
    failure,
    parts::{Part, SAVE, cap},
};
use crate::tui::{
    app::App,
    run::{Run, label_states},
    ui::{bar::Bar, frame, logo::Header, steps},
};

/// The result line (without the time) for these changes: "Agent
/// installed · this host reports to the console".
pub(super) fn done_text(said: &[(Part, bool)]) -> String {
    let heads: Vec<String> = said
        .iter()
        .enumerate()
        .map(|(i, (part, add))| {
            let head = format!(
                "{} {}",
                part.name(),
                if *add { "installed" } else { "removed" }
            );
            if i == 0 { cap(&head) } else { head }
        })
        .collect();
    let tail = match said {
        [(Part::Agent, true)] => " · this host reports to the console",
        [(_, false)] => " · nothing of it is left on this host",
        _ => "",
    };
    format!("{}{tail}", heads.join(" and "))
}

pub(super) fn draw<H: Host>(frame: &mut Frame, head: &Header, app: &App<H>, run: &Run) {
    let t = &app.theme;
    let titles: Vec<String> = run.work.labels.iter().map(|(t, _)| t.clone()).collect();
    // The label holding the call running now.
    let running = run
        .current()
        .and_then(|c| run.work.labels.iter().position(|(_, r)| r.contains(&c)));
    let states: Vec<Option<StepState>> = label_states(run);
    let bar = match running {
        Some(i) => Bar::Busy {
            text: format!("Step {} of {}: {}", i + 1, titles.len(), titles[i]),
            tick: app.tick_count,
        },
        None if run.running() => Bar::Busy {
            text: "Finishing…".into(),
            tick: app.tick_count,
        },
        None if run.ok() => Bar::only(&[("Enter", "Back")]),
        None => Bar::act(&[("Enter", "Try again")]),
    };
    let area = frame::draw(frame, t, head, Some(&run.work.kind.doing()), &app.bar(bar));
    let mut lines = vec![Line::raw("")];
    lines.extend(steps::lines(
        t,
        &titles,
        &states,
        running,
        app.tick_count,
        10,
    ));
    lines.push(Line::raw(""));
    if run.ok() {
        lines.push(Line::styled(
            format!("    ✓ {}{}", run.work.kind.done(), run.took()),
            t.green(),
        ));
    } else if let Some(at) = run.stopped_at() {
        let why = run.states[at].as_ref().map_or("", StepState::detail);
        // Finishing a removal saves no choice: it has no Save row.
        let (save, _) = &run.work.labels[0];
        let todo = match (save == SAVE, run.work.labels[0].1.contains(&at)) {
            (true, true) => "Nothing was changed. Try again saves the choice and goes on.",
            (true, false) => "The choice is saved. Try again goes on from here.",
            (false, _) => "Try again goes on from here.",
        };
        lines.extend(failure(t, why, todo));
    }
    frame.render_widget(Paragraph::new(lines), area);
}
