-- Intelligence schema, step 2 (round 5): undoing what the router learned. Two new tables;
-- no existing table is altered, so this step takes no lock on a table the recorder writes.

-- Facts an operator forgot (`resend-router forget-bounces`). The fact row itself stays, so a
-- replayed webhook is still a duplicate; this mark makes forgetting the same range twice
-- change nothing. Deleted with the facts' retention (by the fact's event time).
CREATE TABLE IF NOT EXISTS intel_forgotten_facts (
    fact_id uuid PRIMARY KEY,
    occurred_at timestamptz NOT NULL,
    forgotten_at timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS intel_forgotten_facts_occurred_idx ON intel_forgotten_facts (occurred_at);

-- One row per forget command run for real, even when it changed nothing (none for --dry-run):
-- what was done, the operator's reason and the counts. Never an address or a digest. Kept.
CREATE TABLE IF NOT EXISTS intel_audit (
    id uuid PRIMARY KEY,
    action text NOT NULL CHECK (action IN ('forget_address', 'forget_bounces')),
    reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 500),
    range_from timestamptz,
    range_to timestamptz,
    facts bigint NOT NULL CHECK (facts >= 0),
    addresses bigint NOT NULL CHECK (addresses >= 0),
    addresses_cleared bigint NOT NULL CHECK (addresses_cleared >= 0),
    domains bigint NOT NULL CHECK (domains >= 0),
    domains_changed bigint NOT NULL CHECK (domains_changed >= 0),
    created_at timestamptz NOT NULL
);
