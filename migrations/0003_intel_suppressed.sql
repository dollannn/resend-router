-- `email.suppressed` marks an address `bounced`. It is address state only: it is not a send
-- and never feeds the sender's bounce rate or the domain learning rule. Additive and
-- idempotent, like 0002.

ALTER TABLE intel_addresses
    ADD COLUMN IF NOT EXISTS suppressions bigint NOT NULL DEFAULT 0 CHECK (suppressions >= 0),
    ADD COLUMN IF NOT EXISTS last_suppressed_at timestamptz;

ALTER TABLE intel_facts DROP CONSTRAINT IF EXISTS intel_facts_signal_check;
ALTER TABLE intel_facts ADD CONSTRAINT intel_facts_signal_check CHECK (
    signal IN ('sent', 'delivered', 'hard_bounce', 'soft_bounce', 'complaint', 'suppressed', 'seen')
);
