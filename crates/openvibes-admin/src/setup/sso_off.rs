//! `helper sso-off`, `passwords-on` and `two-step-reset` (Maintenance ›
//! Console sign-in): single sign-on off, password sign-in on again, the
//! admin's two-step sign-in reset. The CLI does the write and the audit;
//! this only runs it as `openvibes-admin` and puts the answer on one line.

use std::process::ExitCode;

use platform_host::{StepState, runner::Runner};

use super::Ctx;

/// The CLI's one-line answer to `args`, such as `off` or `already off`.
pub fn admin_says<R: Runner>(ctx: &Ctx<R>, args: &[&str]) -> Result<StepState, String> {
    let out = ctx
        .as_admin(args)
        .map_err(|error| super::admin_reset::reason(&error))?;
    Ok(StepState::Done(out.trim().to_owned()))
}

/// `helper sso-off`: prints `done<TAB>RESULT` or `failed<TAB>WHY`.
pub fn run() -> ExitCode {
    run_as_admin(&["sso", "off"])
}

/// A helper verb that runs `args` as `openvibes-admin`: prints
/// `done<TAB>RESULT` or `failed<TAB>WHY`.
pub fn run_as_admin(args: &[&str]) -> ExitCode {
    let (_lock, plan) = match super::begin() {
        Ok(v) => v,
        Err(code) => return code,
    };
    let state = admin_says(&super::host_ctx(&plan, false), args).unwrap_or_else(StepState::Failed);
    println!("{}", state.line());
    ExitCode::SUCCESS
}
