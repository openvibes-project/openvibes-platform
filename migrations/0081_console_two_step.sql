-- Two-step sign-in (#691): an authenticator app (TOTP, RFC 6238) and
-- single-use recovery codes for people who sign in with a password, and the
-- half-signed-in step between the password and the session. Like password
-- hashes, the app's secret is readable only by the console's role.
CREATE TABLE console_totp (
    user_id uuid PRIMARY KEY REFERENCES console_users ON DELETE CASCADE,
    secret bytea NOT NULL CHECK (length(secret) = 20),
    -- NULL while it is being set up: not used to sign in until confirmed.
    confirmed_at timestamptz,
    -- The newest 30-second step accepted, so a code is never taken twice.
    last_step bigint,
    created_at timestamptz NOT NULL
);

-- Ten codes per person, shown once; only their hashes are kept.
CREATE TABLE console_recovery_codes (
    user_id uuid NOT NULL REFERENCES console_users ON DELETE CASCADE,
    code_sha256 bytea NOT NULL CHECK (length(code_sha256) = 32),
    used_at timestamptz,
    PRIMARY KEY (user_id, code_sha256)
);

-- The password was right; the second step is still to come. Bound to the
-- browser, used once, within five minutes, and void when the person's
-- sign-in changes (auth_generation).
CREATE TABLE console_second_step (
    token_sha256 bytea PRIMARY KEY CHECK (length(token_sha256) = 32),
    browser_sha256 bytea NOT NULL CHECK (length(browser_sha256) = 32),
    user_id uuid NOT NULL REFERENCES console_users ON DELETE CASCADE,
    auth_generation bigint NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    CHECK (expires_at > created_at)
);
CREATE INDEX console_second_step_expiry_idx ON console_second_step (expires_at);

-- Whether the session passed a second step: the session API reports its
-- level as multi_factor.
ALTER TABLE console_sessions ADD COLUMN multi_factor boolean NOT NULL DEFAULT false;

REVOKE ALL ON console_totp, console_recovery_codes, console_second_step FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON console_totp, console_recovery_codes, console_second_step
    TO "openvibes-console";
