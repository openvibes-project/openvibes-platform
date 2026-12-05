//! Why a handler could not answer as asked (#573), handled once here.
//!
//! A handler returns [`Handled`] and passes errors up with `?`: a database
//! error becomes [`Failure::Store`], logged with the handler's file and line
//! and answered as the database's problem (never as "Authentication is
//! temporarily unavailable"); a ready answer (a guard's refusal, a
//! validation problem) becomes [`Failure::Answer`] and is sent as it is.

use std::panic::Location;

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};
use platform_store::{PoolError, StoreError};

use super::problem::{ProblemDetails, problem_response};

/// What a handler returns: its answer, or why it has none.
pub(crate) type Handled = Result<Response, Failure>;

/// Why a handler has no answer of its own.
#[derive(Debug)]
pub(crate) enum Failure {
    /// The database failed; `at` is where the `?` was.
    Store {
        error: StoreError,
        at: &'static Location<'static>,
    },
    /// A response already made: a refusal or a validation problem.
    Answer(Response),
}

impl From<StoreError> for Failure {
    #[track_caller]
    fn from(error: StoreError) -> Self {
        Self::Store {
            error,
            at: Location::caller(),
        }
    }
}

impl From<PoolError> for Failure {
    #[track_caller]
    fn from(error: PoolError) -> Self {
        Self::Store {
            error: error.into(),
            at: Location::caller(),
        }
    }
}

impl From<Response> for Failure {
    fn from(response: Response) -> Self {
        Self::Answer(response)
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        match self {
            Self::Answer(response) => response,
            Self::Store { error, at } => {
                // StoreError holds no SQL or parameters, so the log may say it.
                tracing::error!(%error, at = %at, "database request failed");
                problem_response(store_problem())
            }
        }
    }
}

/// One answer for every database error: the API documents it as 503
/// "Read unavailable"; the log above says which error it was.
fn store_problem() -> ProblemDetails {
    ProblemDetails::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "store_unavailable",
        "The database is not available right now",
    )
}

/// Something that does not fail in practice did (the system's random
/// source, serialising the console's own value): logged with `cause`, the
/// error and the caller's file and line, and answered as 500. Use it as
/// `.map_err(|error| internal("what", error))?`.
#[track_caller]
pub(crate) fn internal(cause: &str, error: impl std::fmt::Display) -> Failure {
    tracing::error!(cause, %error, at = %Location::caller(), "internal error");
    Failure::Answer(problem_response(ProblemDetails::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal_error",
        "Something went wrong on the server",
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A handler body whose read fails, and the line of its `?`.
    fn read(fail: StoreError) -> (Handled, u32) {
        let line = line!() + 2; // the `?` below
        let handled = (|| -> Handled {
            Err(fail)?;
            Ok(StatusCode::OK.into_response())
        })();
        (handled, line)
    }

    async fn code(failure: Failure) -> (StatusCode, String) {
        let response = failure.into_response();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("problem JSON");
        (status, json["code"].as_str().unwrap_or_default().to_owned())
    }

    #[tokio::test]
    async fn a_store_error_is_the_databases_problem_not_sign_in() {
        let (handled, line) = read(StoreError::Query);
        let failure = handled.expect_err("fails");
        let Failure::Store { at, .. } = &failure else {
            panic!("a store failure")
        };
        // The `?` itself, not this module's From: the log names the handler's line.
        assert_eq!((at.file(), at.line()), (file!(), line));
        assert_eq!(
            code(failure).await,
            (StatusCode::SERVICE_UNAVAILABLE, "store_unavailable".into())
        );
    }

    #[tokio::test]
    async fn an_internal_error_is_the_servers_problem() {
        assert_eq!(
            code(internal("test", "boom")).await,
            (StatusCode::INTERNAL_SERVER_ERROR, "internal_error".into())
        );
    }

    #[test]
    fn a_ready_answer_is_sent_as_it_is() {
        let refusal = (StatusCode::FORBIDDEN, "no").into_response();
        assert_eq!(
            Failure::from(refusal).into_response().status(),
            StatusCode::FORBIDDEN
        );
    }

    /// Only sign-in, sessions and the access guards answer "Authentication
    /// is temporarily unavailable"; every other handler hands its errors to
    /// `Failure` (#573).
    #[test]
    fn only_sign_in_answers_authentication_unavailable() {
        const SIGN_IN: [&str; 4] = [
            "access/auth_first.rs",
            "access/editor.rs",
            "access/guard.rs",
            "access/users.rs",
        ];
        let needle = concat!("unavailable_auth", "()");
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let (mut dirs, mut found) = (vec![src.clone()], Vec::new());
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).expect("read src") {
                let path = entry.expect("dir entry").path();
                if path.is_dir() {
                    dirs.push(path);
                    continue;
                }
                let name = path.strip_prefix(&src).expect("under src");
                let name = name.to_string_lossy().replace('\\', "/");
                if path.extension().is_some_and(|ext| ext == "rs")
                    && !SIGN_IN.contains(&name.as_str())
                    && std::fs::read_to_string(&path)
                        .expect("read")
                        .contains(needle)
                {
                    found.push(name);
                }
            }
        }
        found.sort();
        assert!(found.is_empty(), "{needle} outside sign-in: {found:?}");
    }
}
