//! Maintenance › Optional parts, key by key (maint2.py, maint2b.py).

use platform_host::{HostError, Step};

use crate::{
    setup::plan::plan_of,
    tui::{
        app::{App, Key, Question},
        maint::Page,
        script_host::{PLAN, SetupHost, screen, set_up, type_text},
    },
};

fn page(answers: Vec<Result<String, HostError>>) -> App<SetupHost> {
    let mut app = set_up(answers);
    app.open_page(Page::Parts);
    app
}

/// The detail of the question asked (the bar cuts it when the line is full).
fn detail(app: &App<SetupHost>) -> String {
    match &app.question {
        Some((Question::Maint { detail, .. }, _)) => detail.clone(),
        other => panic!("no Maintenance question: {other:?}"),
    }
}

/// Ticks `row` with Space.
fn tick(app: &mut App<SetupHost>, row: usize) {
    app.nav.row = row;
    app.key(Key::Char(' '));
}

fn apply(app: &mut App<SetupHost>) {
    app.nav.row = 1;
    app.key(Key::Enter);
}

fn yes_and_password(app: &mut App<SetupHost>) {
    // A removal starts on No: move to Yes first.
    if app.question.as_ref().is_some_and(|(_, yes)| !yes) {
        app.key(Key::Left);
    }
    app.key(Key::Enter);
    type_text(app, "pw");
    app.key(Key::Enter);
}

fn calls(app: &App<SetupHost>) -> Vec<String> {
    app.host
        .calls
        .borrow()
        .iter()
        .map(|c| c.0.clone())
        .collect()
}

/// The `setup-step` calls made, sorted, and every step's, sorted.
fn repairs(calls: &[String]) -> (Vec<String>, Vec<String>) {
    let mut made: Vec<String> = calls
        .iter()
        .filter(|c| c.starts_with("setup-step"))
        .cloned()
        .collect();
    let mut all: Vec<String> = Step::ALL
        .iter()
        .map(|s| format!("setup-step {} --repair", s.name()))
        .collect();
    made.sort();
    all.sort();
    (made, all)
}

#[test]
fn the_page_shows_what_is_installed() {
    let app = page(vec![]);
    let text = screen(&app);
    for want in [
        "[x] Agent on this host",
        "watch this host too",
        "nothing changed yet",
        "Space  Select/deselect",
        "Enter  Confirm",
        "The agent reports this host's own findings and alarms.",
    ] {
        assert!(text.contains(want), "missing {want:?} in\n{text}");
    }
}

#[test]
fn apply_saves_the_whole_plan_then_repairs() {
    let mut app = set_up(vec![]);
    app.host.plan = PLAN.replace(", \"agent\"]", "]");
    app.open_page(Page::Parts);
    assert!(screen(&app).contains("[ ] Agent on this host"));
    tick(&mut app, 0);
    assert!(screen(&app).contains("install the agent"));
    apply(&mut app);
    assert!(screen(&app).contains("Install the agent?"));
    yes_and_password(&mut app);
    let calls = calls(&app);
    let plan = plan_of(PLAN).unwrap();
    assert_eq!(calls[0], format!("setup-plan {}", plan.args().join(" ")));
    assert_eq!(calls[1], "setup-step packages --repair");
    let (made, all) = repairs(&calls);
    assert_eq!(made, all);
    assert_eq!(calls.last().unwrap(), "setup-status");
    let text = screen(&app);
    for want in [
        "Installing the agent",
        "Save the choice",
        "Install the agent",
        "Ready",
        "Agent installed · this host reports to the console",
        "Enter  Back",
    ] {
        assert!(text.contains(want), "missing {want:?} in\n{text}");
    }
    app.key(Key::Enter);
    assert_ne!(app.nav.screen, crate::tui::nav::Screen::Maint(Page::Parts));
}

#[test]
fn unticking_the_agent_asks_starting_on_no() {
    let mut app = page(vec![]);
    tick(&mut app, 0);
    let text = screen(&app);
    assert!(
        text.contains("remove the agent")
            && text.contains("Removing the agent also removes its data from this host."),
        "{text}"
    );
    apply(&mut app);
    let text = screen(&app);
    assert!(text.contains("Remove the agent?"), "{text}");
    assert_eq!(detail(&app), "its data goes too");
    assert!(text.contains(" Yes  [ No ]"), "{text}");
    app.key(Key::Enter);
    assert!(app.question.is_none() && app.asking.is_none());
    assert!(calls(&app).is_empty());
}

#[test]
fn removing_the_agent_runs_remove_steps_for_the_agent_only() {
    let mut app = page(vec![]);
    tick(&mut app, 0);
    apply(&mut app);
    yes_and_password(&mut app);
    let calls = calls(&app);
    assert!(calls[0].starts_with("setup-plan "), "{}", calls[0]);
    assert!(
        !calls[0].contains("agent,") && !calls[0].contains(",agent"),
        "{}",
        calls[0]
    );
    for step in ["backup", "stop", "firewall", "packages", "purge", "admin"] {
        let want = format!("remove-step {step} --components agent");
        assert!(calls.contains(&want), "missing {want:?} in {calls:?}");
    }
    assert!(!calls.iter().any(|c| c.contains("--backup")));
    // Removal only: every Repair step exactly once, then the status.
    let (made, all) = repairs(&calls);
    assert_eq!(made, all);
    let text = screen(&app);
    for want in [
        "Removing the agent",
        "Stop the agent",
        "Remove the agent",
        "Remove its data",
        "Agent removed · nothing of it is left on this host",
    ] {
        assert!(text.contains(want), "missing {want:?} in\n{text}");
    }
}

#[test]
fn nothing_changed_enter_does_nothing() {
    let mut app = page(vec![]);
    apply(&mut app);
    assert!(app.question.is_none() && app.asking.is_none());
    assert!(calls(&app).is_empty());
}

#[test]
fn every_question_fits_the_bar_with_its_buttons() {
    type Setup = fn(&mut App<SetupHost>);
    let cases: [(Setup, &[usize], &str, &str); 2] = [
        (
            |a| a.host.plan = PLAN.replace(", \"agent\"]", "]"),
            &[0],
            "Install the agent?",
            "watch this host too",
        ),
        (|_| {}, &[0], "Remove the agent?", "its data goes too"),
    ];
    for (setup, ticks, text, detail) in cases {
        let mut app = set_up(vec![]);
        setup(&mut app);
        app.open_page(Page::Parts);
        for row in ticks {
            tick(&mut app, *row);
        }
        apply(&mut app);
        let bar = screen(&app);
        for want in [text, detail, "Yes", "No"] {
            assert!(bar.contains(want), "missing {want:?} in\n{bar}");
        }
    }
}

#[test]
fn a_failed_run_keeps_its_try_again_after_leaving_the_page() {
    // The plan and four remove steps pass; purge fails.
    let mut answers: Vec<Result<String, HostError>> =
        (0..5).map(|_| Ok("done\tok".to_owned())).collect();
    answers.push(Ok("failed\tboom".into()));
    let mut app = page(answers);
    tick(&mut app, 0);
    apply(&mut app);
    yes_and_password(&mut app);
    assert!(screen(&app).contains("Try again"));
    app.key(Key::Esc);
    app.open_page(Page::Parts);
    assert!(screen(&app).contains("Try again"));
    app.key(Key::Enter);
    type_text(&mut app, "pw");
    app.key(Key::Enter);
    let calls = calls(&app);
    assert_eq!(
        calls[6], "remove-step purge --components agent",
        "{calls:?}"
    );
    assert!(screen(&app).contains("Agent removed"));
}

#[test]
fn an_unreadable_plan_offers_no_choices() {
    let mut app = set_up(vec![]);
    app.host.plan = "not a plan".into();
    app.open_page(Page::Parts);
    let text = screen(&app);
    assert!(text.contains("The plan cannot be read"), "{text}");
    assert!(!text.contains("Space"), "{text}");
}

#[test]
fn a_half_done_job_blocks_apply_with_repairs_words() {
    for (kind, want) in [
        ("update", "An update stopped half way: finish it first."),
        ("uninstall", "An uninstall stopped half way:"),
    ] {
        let mut app = page(vec![]);
        app.half_done = Some(kind.into());
        tick(&mut app, 0);
        apply(&mut app);
        assert!(app.question.is_none() && app.asking.is_none());
        assert!(calls(&app).is_empty());
        let text = screen(&app);
        assert!(text.contains(want), "{text}");
    }
    // Nothing changed: still silent.
    let mut app = page(vec![]);
    app.half_done = Some("update".into());
    apply(&mut app);
    assert!(app.outcome.is_none());
}

#[test]
fn a_step_group_with_one_skipped_call_still_shows_done() {
    let ok = |t: &str| Ok(t.to_owned());
    let mut app = page(vec![
        ok("done\tok"),
        ok("done\tok"),
        ok("done\tok"),
        ok("done\tok"),
        ok("done\tok"),
        ok("done\tremoved the agent's data and account"),
        ok("skipped\tthe administration tool stays: other parts remain"),
    ]);
    tick(&mut app, 0);
    apply(&mut app);
    yes_and_password(&mut app);
    let text = screen(&app);
    let row = text.lines().find(|l| l.contains("Remove its data"));
    assert!(row.is_some_and(|l| l.contains("✓")), "{text}");
    assert!(!text.contains("–"), "{text}");
}
