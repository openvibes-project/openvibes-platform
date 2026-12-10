//! Step 11: the baseline rules, and the optional sets the rules package
//! carries, trusted and published for agents to fetch.

use platform_host::{
    StepState,
    runner::{Program::Rpm, Runner},
};

use super::{Ctx, base::install, plan::Component};

const RULES: &str = "/usr/share/openvibes/rules";

/// The rule sets the rules package may carry, as `STEM.json` and
/// `STEM.key`: the baseline findings rules, always; then, when present, the
/// threat-alarm rules (rules v2, only a P14 agent runs them) and the
/// project's hardening sets (L1 from rules v5, L2 once signed), which the
/// platform switches per asset group.
const BASELINE: &str = "baseline";
const ALARMS: &str = "alarms";
const OPTIONAL: [&str; 3] = [ALARMS, "hardening-linux-l1", "hardening-linux-l2"];

/// `RULE_SET ISSUER_KEY_ID PUBLIC_KEY` from `STEM.key`.
fn set_key<R: Runner>(ctx: &Ctx<R>, stem: &str) -> Result<[String; 3], String> {
    let text = ctx.read(&format!("{RULES}/{stem}.key"))?;
    let fields: Vec<String> = text.split_whitespace().map(str::to_owned).collect();
    <[String; 3]>::try_from(fields)
        .map_err(|_| format!("{RULES}/{stem}.key: want RULE_SET ISSUER_KEY_ID PUBLIC_KEY"))
}

fn baseline_key<R: Runner>(ctx: &Ctx<R>) -> Result<[String; 3], String> {
    set_key(ctx, BASELINE)
}

/// The trust line of an optional set when the package carries it; an
/// unreadable or malformed key next to `STEM.json` is an error, as for the
/// baseline, so the rules are never silently left unpublished.
fn optional_key<R: Runner>(ctx: &Ctx<R>, stem: &str) -> Result<Option<[String; 3]>, String> {
    if ctx.exists(&format!("{RULES}/{stem}.json")) {
        set_key(ctx, stem).map(Some)
    } else {
        Ok(None)
    }
}

/// The published version of `set` (`rules list`: `SET vN keys …`).
fn published<R: Runner>(ctx: &Ctx<R>, set: &str) -> Result<Option<u64>, String> {
    Ok(ctx.as_admin(&["rules", "list"])?.lines().find_map(|line| {
        line.strip_prefix(&format!("{set} v"))?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    }))
}

/// Whether `rules list` marks `set` retired (its line ends in ` retired`).
fn retired<R: Runner>(ctx: &Ctx<R>, set: &str) -> Result<bool, String> {
    Ok(ctx
        .as_admin(&["rules", "list"])?
        .lines()
        .any(|line| line.split_whitespace().next() == Some(set) && line.ends_with(" retired")))
}

/// The version of the envelope the installed package carries, if any.
fn installed<R: Runner>(ctx: &Ctx<R>, stem: &str) -> Option<u64> {
    let text = ctx.read(&format!("{RULES}/{stem}.json")).ok()?;
    serde_json::from_str::<serde_json::Value>(&text).ok()?["rule_set_version"].as_u64()
}

/// Done while the published version is at least the installed package's,
/// so a newer package (Update, or dnf) makes the step Todo and Repair or
/// Update publishes it.
pub fn rules_check<R: Runner>(ctx: &Ctx<R>) -> Result<StepState, String> {
    if !ctx.plan.has(Component::Rules) {
        return Ok(StepState::Skipped("baseline rules not chosen".into()));
    }
    let set = baseline_key(ctx).map_or_else(|_| "baseline".to_owned(), |[set, _, _]| set);
    // An admin who retired the set stopped serving it on purpose, and
    // `rules publish` refuses a retired set: nothing for Repair to fix.
    if retired(ctx, &set)? {
        return Ok(StepState::Skipped(format!("rule set {set} retired")));
    }
    let current = |set: &str, stem: &str| -> Result<Option<u64>, String> {
        Ok(published(ctx, set)?
            .filter(|version| installed(ctx, stem).is_none_or(|newest| newest <= *version)))
    };
    let Some(version) = current(&set, BASELINE)? else {
        return Ok(StepState::Todo);
    };
    let mut done = format!("rule set {set} v{version} published");
    for stem in OPTIONAL {
        if let Some([set, _, _]) = optional_key(ctx, stem)?
            && !retired(ctx, &set)?
        {
            match current(&set, stem)? {
                Some(version) => done.push_str(&format!(", {set} v{version}")),
                None => return Ok(StepState::Todo),
            }
        }
    }
    Ok(StepState::Done(done))
}

pub fn rules_apply<R: Runner>(ctx: &Ctx<R>) -> Result<StepState, String> {
    if !ctx.plan.has(Component::Rules) {
        return rules_check(ctx);
    }
    if !ctx.succeeds(Rpm, &["-q", "--quiet", "openvibes-rules-baseline"]) {
        match install(ctx, &["openvibes-rules-baseline"]) {
            Ok(()) => {}
            Err(error)
                if error.contains("No match for argument")
                    || error.starts_with("no openvibes-rules-baseline package") =>
            {
                return Ok(StepState::Skipped(
                    "the baseline rules package is not available yet".into(),
                ));
            }
            Err(error) => return Err(error),
        }
    }
    let [set, issuer, key] = baseline_key(ctx)?;
    ctx.as_admin(&["rules", "trust", "add", &set, &issuer, "--", &key])?;
    ctx.as_admin(&["rules", "publish", &format!("{RULES}/{BASELINE}.json")])?;
    let mut done = format!("rule set {set} published");
    for stem in OPTIONAL {
        if let Some([set, issuer, key]) = optional_key(ctx, stem)?
            && !retired(ctx, &set)?
        {
            ctx.as_admin(&["rules", "trust", "add", &set, &issuer, "--", &key])?;
            ctx.as_admin(&["rules", "publish", &format!("{RULES}/{stem}.json")])?;
            done.push_str(&format!(", {set} published"));
        }
    }
    Ok(StepState::Done(done))
}

#[cfg(test)]
#[path = "fleet_tests.rs"]
mod tests;
