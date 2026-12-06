-- Agent packages (#388, protocol P23): the distribution service lets a new
-- host download the agent package with an enrollment token while
-- enrollment would accept it. It reads only what that check needs, never
-- writes, and a download uses none of the token's uses.
GRANT SELECT (token_id, token_sha256, expires_at, max_uses, revoked_at, standing)
    ON enrollment_tokens TO "openvibes-distribution";
GRANT SELECT (token_id) ON token_uses TO "openvibes-distribution";
