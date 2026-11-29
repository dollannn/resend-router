-- Intelligence schema, step 3 (round 6). New tables only.

-- A check value made with INTEL_HASH_KEY when intelligence first starts with this table: the
-- first 8 bytes of HMAC-SHA256(key, "resend-router/intel-key-check/v1"), in hex. It reveals
-- nothing usable about the key and lets every start and every operator command notice a
-- different key (every digest would silently match nothing).
CREATE TABLE IF NOT EXISTS intel_key_check (
    id smallint PRIMARY KEY CHECK (id = 1),
    check_value text NOT NULL CHECK (char_length(check_value) = 16),
    created_at timestamptz NOT NULL
);

-- When the maintenance task last tried to look up a blocked domain again (even if the lookup
-- failed), so it takes the least recently tried first. Rows not tried for 30 days are deleted.
CREATE TABLE IF NOT EXISTS intel_dns_refresh (
    domain text PRIMARY KEY,
    tried_at timestamptz NOT NULL
);
