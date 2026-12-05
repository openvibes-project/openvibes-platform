-- Security keys and passkeys (WebAuthn) as a second step (#691), several
-- per person, each named. Only public keys are kept: the credential is
-- webauthn-rs's record (public key, signature counter, flags).
CREATE TABLE console_security_keys (
    key_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL REFERENCES console_users ON DELETE CASCADE,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
    credential_id bytea NOT NULL UNIQUE,
    credential jsonb NOT NULL,
    created_at timestamptz NOT NULL,
    last_used_at timestamptz
);
CREATE INDEX console_security_keys_user_idx ON console_security_keys (user_id);

-- The challenge of a key being added or used, one at a time per person,
-- for two minutes; taken (deleted) when the browser answers.
CREATE TABLE console_key_ceremonies (
    user_id uuid PRIMARY KEY REFERENCES console_users ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN ('add', 'sign_in')),
    state jsonb NOT NULL,
    expires_at timestamptz NOT NULL
);

REVOKE ALL ON console_security_keys, console_key_ceremonies FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON console_security_keys, console_key_ceremonies
    TO "openvibes-console";
