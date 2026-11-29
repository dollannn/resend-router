-- Retention for the intelligence tables: facts older than 395 days and addresses with no
-- event for 395 days are deleted; DNS cache rows not read or refreshed for 30 days are
-- deleted. Additive and idempotent, like 0002.

CREATE INDEX IF NOT EXISTS intel_addresses_last_event_idx ON intel_addresses (last_event_at);

ALTER TABLE intel_domain_dns
    ADD COLUMN IF NOT EXISTS last_read_at timestamptz NOT NULL DEFAULT now();
