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
