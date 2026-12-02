-- Intelligence schema, step 4: sending-health alerts by email. Two nullable columns on the
-- alerts table, which only the maintenance task writes (never the recorder), and one new
-- table. Adding a nullable column without a default rewrites no row, and an older build,
-- which names its columns, ignores them. Nothing is dropped or changed.

-- When the alert's mail was last handed to Resend, confirmed or not (the retry clock), and
-- when Resend confirmed it (2xx): once set, the alert is never mailed again.
ALTER TABLE intel_health_alerts
    ADD COLUMN IF NOT EXISTS email_attempted_at timestamptz,
    ADD COLUMN IF NOT EXISTS emailed_at timestamptz;

-- Each ALERT_EMAIL_TEST marker whose test mail Resend confirmed (2xx). A marker found here is
-- never mailed again, across restarts. Holds no address. Kept.
CREATE TABLE IF NOT EXISTS intel_alert_email_tests (
    marker text PRIMARY KEY CHECK (char_length(marker) BETWEEN 1 AND 40),
    sent_at timestamptz NOT NULL
);
