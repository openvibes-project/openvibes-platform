# integration-agent

`scripts/integration-agent.sh`: the cross-repository integration test (spec
section 8). The real `openvibes-agent` binary, built at the revision the
platform pins for `openvibes-core`, runs against `openvibes-ingest` and
PostgreSQL. Everything runs as the current, unprivileged user under
`target/integration/run`, which is recreated on every run.

## What it proves

1. Platform up: a throwaway PostgreSQL cluster (Unix socket only) whose
   admin role `openvibes-admin` may create roles but is not a superuser, as in
   the documented install,
   `openvibes-admin migrate` and `maintenance`, the built-in CA (root,
   intermediate, a server certificate for `localhost` and `127.0.0.1`),
   ingest on loopback until `/ready` answers.
2. The agent, with a signed test bundle (`integration_bundle` example, two
   always-true rules) and a token from `openvibes-admin token create`,
   enrolls, sends an accepted heartbeat, and reports its two matches once
   as started (protocol P13): two open `current_findings` rows with source
   `changes` for the agent and two history rows in `findings`, each naming
   its rule set.
   Before that, with the agent's own certificate (read from its
   `identity.sqlite`), curl posts an `AlarmBatch` (protocol P14) three
   times: one alarm stored, its count raised to 3; after a `program`
   suppression is inserted, a second alarm is stored closed as a false
   positive.
3. **Restart:** the agent is stopped and started; it reconnects (a new
   accepted heartbeat), scans again, and with unchanged matches nothing new
   is stored.
4. **Renewal:** with the agent stopped, `obtained_at_ms` in its
   `identity.sqlite` is set to 0, which makes renewal due at once (it is due
   at two thirds of the lifetime). This avoids faking the clock, which would
   future-date findings that ingest then refuses. The agent gets a second
   certificate, and that certificate authenticates the next heartbeat.
5. **Revocation and re-enrollment:** with the agent stopped, it is revoked
   and its scan interval set to 60 s. On restart it gets 403
   `identity_revoked` and forgets its identity. With a new token it
   re-enrolls as a new `agent_id` (the old one stays `revoked`); the
   platform has no match state for that id, so the agent's first change set
   is refused and it sends a replace: both matches are open again under the
   new `agent_id`.

6. **Expired certificate:** with the agent stopped, its stored certificate
   is marked expired; given a token with a use left, it re-enrolls on its
   own as a new `agent_id` and reports its matches again by replace
   (protocols P5, P13).
   With only its used single-use token it would stay refused (401), which
   the run checked before adding the token.

7. **Rule distribution (SP2):** `openvibes-distribution` starts with the
   least-privilege `openvibes-distribution` role. The operator trusts the
   integration key and publishes, through `openvibes-admin rules`, the exact
   v1 file the agent already accepted (a re-signed v1 would differ and the
   agent would refuse it as a conflict). The agent switches to
   `distribution_url` without a `bundle_file`:
   - it polls and gets 204 for its current v1;
   - after v2 is published it gets 200, and findings from v2's new rule
     `integration.v2` arrive;
   - with distribution stopped it keeps scanning on v2 (a new scan in its
     log; with P13 an unchanged match stores nothing) and does not exit;
   - distribution then serves a v3 signed by a key only the platform
     trusts (`integration.seed8`): the agent refuses it, keeps scanning on
     v2, and no `integration.v3` finding is stored;
   - revoked, it is told 403 `identity_revoked` by distribution.

A full run takes 4 to 5 minutes, because the agent ticks every 60 s.

Checks read only real state: PostgreSQL rows, the agent's `queue.sqlite`,
and the JSON request logs of ingest and distribution.

## Run

```sh
scripts/integration-agent.sh
```

Exit 0 with one `ok:` line per check. On failure it prints `FAIL: ...`, the
tails of the ingest, distribution, and agent logs, and stops every process it started.

| Variable | Default | Use |
|---|---|---|
| `OPENVIBES_BIN_DIR` | builds `target/release` | where `openvibes-ingest`, `openvibes-distribution`, and `openvibes-admin` are (e.g. `/usr/bin` after installing the RPMs) |
| `AGENT_BIN` | builds into `target/integration/agent` | a prebuilt agent at the pinned revision |
| `BUNDLE_BIN` | `cargo run` of the example | a prebuilt `integration_bundle` |
| `INGEST_PORT`, `HEALTH_PORT` | 28423, 28480 | loopback ports |
| `DIST_PORT`, `DIST_HEALTH_PORT` | 28424, 28481 | distribution's loopback ports |
| `INTEGRATION_DIR` | `target/integration/run` | working directory; every ancestor must be owned by root or the current user (the agent refuses its state directory otherwise) |

## Requirements

`postgresql-server` (`initdb`, `pg_ctl`, `createdb`, `psql`), `sqlite`,
`jq`, `curl`, a Rust toolchain, and git access to the (public) agent
repository (`CARGO_NET_GIT_FETCH_WITH_CLI=true` is set by the script).
`scripts/integration-lib.sh` holds the shared helpers: `agent_rev`,
`build_agent`, `wait_for`, and `start_platform` (PostgreSQL, schema, CA,
and ingest until `/ready`, with an `EXIT` trap that stops them and prints
every log's tail on failure), which the load test reuses.

## How to test

The script is the test. Each check was first seen failing: no token file
(`agent enrolled` fails), a wrong finding count, a wrong key for the bundle,
renewal not forced, a wrong status for the revocation answer. A run that
fails early (for example `INGEST_PORT=1`) leaves no process behind.

CI: the `integration` job installs the AlmaLinux 10 RPMs (job `almalinux`)
and the agent RPM from the pinned revision (job `agent-rpm`) in an
`almalinux:10` container, with PostgreSQL 17 from the PostgreSQL project,
and runs this script as an unprivileged user `ci` with
`OPENVIBES_BIN_DIR=/usr/bin` and `INTEGRATION_DIR=/home/ci/run` (`initdb`
refuses root). This is spec section 1, item 1, on the appliance's base.
