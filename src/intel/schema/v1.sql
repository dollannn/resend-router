-- Intelligence schema, step 1. Applied by src/intel/schema.rs only when intelligence is
-- enabled, in one transaction under an advisory lock, and recorded in intel_schema_version.
-- Idempotent. Recipient addresses are never stored in clear: recipient_hash / address_hash is
-- hex HMAC-SHA256 of the normalised address under INTEL_HASH_KEY. Domains are stored in clear.

-- One row per verified webhook that carries a signal (sent, delivered, bounced, complained,
-- suppressed), deduplicated on svix-id. recipient_domain / recipient_hash are set only when the
-- event has exactly one recipient. Deleted after 35 days.
CREATE TABLE IF NOT EXISTS intel_facts (
    id uuid PRIMARY KEY,
    source_svix_id text NOT NULL UNIQUE,
    event_type text NOT NULL,
    signal text NOT NULL CHECK (signal IN ('sent', 'delivered', 'hard_bounce', 'soft_bounce', 'complaint', 'suppressed')),
    sender_domain text,
    recipient_count integer NOT NULL CHECK (recipient_count >= 0),
    recipient_domain text,
    recipient_hash text,
    resend_email_id text,
    bounce_type text,
    bounce_subtype text,
    event_at timestamptz,
    received_at timestamptz NOT NULL,
    occurred_at timestamptz GENERATED ALWAYS AS (COALESCE(event_at, received_at)) STORED,
    origin text NOT NULL CHECK (origin IN ('webhook', 'backfill'))
);

-- 24-hour health numbers and fact retention.
CREATE INDEX IF NOT EXISTS intel_facts_occurred_idx ON intel_facts (occurred_at);

-- Deleted after 395 days without an event.
CREATE TABLE IF NOT EXISTS intel_addresses (
    address_hash text PRIMARY KEY,
    domain text NOT NULL,
    delivered bigint NOT NULL DEFAULT 0 CHECK (delivered >= 0),
    hard_bounces bigint NOT NULL DEFAULT 0 CHECK (hard_bounces >= 0),
    soft_bounces bigint NOT NULL DEFAULT 0 CHECK (soft_bounces >= 0),
    complaints bigint NOT NULL DEFAULT 0 CHECK (complaints >= 0),
    suppressions bigint NOT NULL DEFAULT 0 CHECK (suppressions >= 0),
    first_seen_at timestamptz NOT NULL,
    last_event_at timestamptz NOT NULL,
    last_delivered_at timestamptz,
    last_hard_bounce_at timestamptz,
    last_complaint_at timestamptz,
    last_suppressed_at timestamptz,
    state text NOT NULL DEFAULT 'ok' CHECK (state IN ('ok', 'bounced', 'complained')),
    updated_at timestamptz NOT NULL
);

-- The learning rule: distinct addresses of a domain hard-bounced within 30 days.
CREATE INDEX IF NOT EXISTS intel_addresses_domain_bounce_idx ON intel_addresses (domain, last_hard_bounce_at);
-- Address retention.
CREATE INDEX IF NOT EXISTS intel_addresses_last_event_idx ON intel_addresses (last_event_at);

-- Counters per recipient domain, and the learned state (ok, suspect, blocked) last settled by
-- the learning rule. Lists and manual entries are applied when reading, not stored here.
CREATE TABLE IF NOT EXISTS intel_domains (
    domain text PRIMARY KEY,
    addresses bigint NOT NULL DEFAULT 0 CHECK (addresses >= 0),
    delivered bigint NOT NULL DEFAULT 0 CHECK (delivered >= 0),
    hard_bounces bigint NOT NULL DEFAULT 0 CHECK (hard_bounces >= 0),
    soft_bounces bigint NOT NULL DEFAULT 0 CHECK (soft_bounces >= 0),
    complaints bigint NOT NULL DEFAULT 0 CHECK (complaints >= 0),
    first_seen_at timestamptz NOT NULL,
    last_event_at timestamptz NOT NULL,
    last_hard_bounce_at timestamptz,
    learned_state text NOT NULL DEFAULT 'ok' CHECK (learned_state IN ('ok', 'suspect', 'blocked')),
    learned_changed_at timestamptz,
    updated_at timestamptz NOT NULL
);

-- Domains with a learned state, for the periodic refresh and the health listing.
CREATE INDEX IF NOT EXISTS intel_domains_learned_idx ON intel_domains (learned_state) WHERE learned_state <> 'ok';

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

-- The 7-day health window.
CREATE INDEX IF NOT EXISTS intel_sender_daily_day_idx ON intel_sender_daily (day);

-- Cache of mail-record facts. A NULL boolean is an unknown fact; mx_known / spf_known false
-- mean that query failed. At most 5 MX names and 512 characters of SPF are kept. Deleted 30
-- days after the last read or refresh.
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
