-- Intelligence schema, step 1. Applied by src/intel/schema.rs only when intelligence is
-- enabled, under an advisory lock, and recorded in intel_schema_version. Idempotent.


-- One row per recipient of every verified webhook (normally one recipient per event).
CREATE TABLE IF NOT EXISTS intel_facts (
    id uuid PRIMARY KEY,
    source_svix_id text NOT NULL,
    recipient_index integer NOT NULL CHECK (recipient_index >= 0),
    event_type text,
    -- What the event means for deliverability; NULL for inbound and non-email events.
    signal text CHECK (signal IN ('sent', 'delivered', 'hard_bounce', 'soft_bounce', 'complaint', 'seen')),
    sender_domain text,
    recipient_domain text,
    recipient_hash text,
    resend_email_id text,
    bounce_type text,
    bounce_subtype text,
    event_at timestamptz,
    received_at timestamptz NOT NULL,
    occurred_at timestamptz GENERATED ALWAYS AS (COALESCE(event_at, received_at)) STORED,
    origin text NOT NULL CHECK (origin IN ('webhook', 'backfill')),
    UNIQUE (source_svix_id, recipient_index)
);

CREATE INDEX IF NOT EXISTS intel_facts_recipient_hash_idx ON intel_facts (recipient_hash);
CREATE INDEX IF NOT EXISTS intel_facts_sender_occurred_idx ON intel_facts (sender_domain, occurred_at);
CREATE INDEX IF NOT EXISTS intel_facts_occurred_idx ON intel_facts (occurred_at);

CREATE TABLE IF NOT EXISTS intel_addresses (
    address_hash text PRIMARY KEY,
    domain text NOT NULL,
    delivered bigint NOT NULL DEFAULT 0 CHECK (delivered >= 0),
    hard_bounces bigint NOT NULL DEFAULT 0 CHECK (hard_bounces >= 0),
    soft_bounces bigint NOT NULL DEFAULT 0 CHECK (soft_bounces >= 0),
    complaints bigint NOT NULL DEFAULT 0 CHECK (complaints >= 0),
    first_seen_at timestamptz NOT NULL,
    last_event_at timestamptz NOT NULL,
    last_delivered_at timestamptz,
    last_hard_bounce_at timestamptz,
    last_complaint_at timestamptz,
    state text NOT NULL DEFAULT 'ok' CHECK (state IN ('ok', 'bounced', 'complained')),
    updated_at timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS intel_addresses_domain_idx ON intel_addresses (domain);

CREATE TABLE IF NOT EXISTS intel_domains (
    domain text PRIMARY KEY,
    addresses bigint NOT NULL DEFAULT 0 CHECK (addresses >= 0),
    hard_bounced_addresses bigint NOT NULL DEFAULT 0 CHECK (hard_bounced_addresses >= 0),
    delivered bigint NOT NULL DEFAULT 0 CHECK (delivered >= 0),
    hard_bounces bigint NOT NULL DEFAULT 0 CHECK (hard_bounces >= 0),
    soft_bounces bigint NOT NULL DEFAULT 0 CHECK (soft_bounces >= 0),
    complaints bigint NOT NULL DEFAULT 0 CHECK (complaints >= 0),
    first_seen_at timestamptz NOT NULL,
    last_event_at timestamptz NOT NULL,
    last_hard_bounce_at timestamptz,
    state text NOT NULL DEFAULT 'ok' CHECK (state IN ('ok', 'suspect', 'blocked')),
    state_source text NOT NULL DEFAULT 'learned' CHECK (state_source IN ('learned', 'list', 'manual')),
    updated_at timestamptz NOT NULL
);

-- Written by hand (see README). Overrides the bundled lists and learning.
CREATE TABLE IF NOT EXISTS intel_manual_domains (
    domain text PRIMARY KEY CHECK (domain <> '' AND domain = lower(domain)),
    action text NOT NULL CHECK (action IN ('block', 'allow')),
    note text,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS intel_sender_daily (
    sender_domain text NOT NULL,
    day date NOT NULL,
    sent bigint NOT NULL DEFAULT 0 CHECK (sent >= 0),
    delivered bigint NOT NULL DEFAULT 0 CHECK (delivered >= 0),
    hard_bounces bigint NOT NULL DEFAULT 0 CHECK (hard_bounces >= 0),
    soft_bounces bigint NOT NULL DEFAULT 0 CHECK (soft_bounces >= 0),
    complaints bigint NOT NULL DEFAULT 0 CHECK (complaints >= 0),
    PRIMARY KEY (sender_domain, day)
);

CREATE INDEX IF NOT EXISTS intel_sender_daily_day_idx ON intel_sender_daily (day);

-- Cache of successful mail-record lookups, refreshed after a day.
-- Cache of mail-record facts. A NULL boolean is an unknown fact; mx_known / spf_known false
-- mean that query failed. At most 5 MX names and 512 characters of SPF are kept.
CREATE TABLE IF NOT EXISTS intel_domain_dns (
    domain text PRIMARY KEY,
    checked_at timestamptz NOT NULL,
    last_read_at timestamptz NOT NULL,
    domain_exists boolean,
    mx_known boolean NOT NULL,
    mx_hosts text[] NOT NULL CHECK (cardinality(mx_hosts) <= 5),
    mx_count integer NOT NULL CHECK (mx_count >= 0),
    null_mx boolean NOT NULL,
    mx_resolves boolean,
    has_address boolean,
    spf_known boolean NOT NULL,
    spf text CHECK (char_length(spf) <= 512)
);

-- One row per sender domain and UTC day on which its rates crossed a threshold.
CREATE TABLE IF NOT EXISTS intel_health_alerts (
    id uuid PRIMARY KEY,
    sender_domain text NOT NULL,
    day date NOT NULL,
    sends bigint NOT NULL,
    delivered bigint NOT NULL,
    hard_bounces bigint NOT NULL,
    complaints bigint NOT NULL,
    hard_bounce_rate double precision NOT NULL,
    complaint_rate double precision NOT NULL,
    created_at timestamptz NOT NULL,
    notify_attempted_at timestamptz,
    notified_at timestamptz,
    UNIQUE (sender_domain, day)
);

-- Set once the facts have been backfilled from webhook_events.
CREATE TABLE IF NOT EXISTS intel_backfill (
    id smallint PRIMARY KEY CHECK (id = 1),
    completed_at timestamptz NOT NULL,
    events_scanned bigint NOT NULL,
    facts_recorded bigint NOT NULL
);


ALTER TABLE intel_addresses
    ADD COLUMN IF NOT EXISTS suppressions bigint NOT NULL DEFAULT 0 CHECK (suppressions >= 0),
    ADD COLUMN IF NOT EXISTS last_suppressed_at timestamptz;

ALTER TABLE intel_facts DROP CONSTRAINT IF EXISTS intel_facts_signal_check;
ALTER TABLE intel_facts ADD CONSTRAINT intel_facts_signal_check CHECK (
    signal IN ('sent', 'delivered', 'hard_bounce', 'soft_bounce', 'complaint', 'suppressed', 'seen')
);


CREATE INDEX IF NOT EXISTS intel_addresses_last_event_idx ON intel_addresses (last_event_at);

