# resend-router

Durable Resend webhook router for cases where Resend cannot scope webhook delivery by domain.

The service receives every Resend webhook, verifies the Resend/Svix signature, routes matching events to configured destinations, and retries failed downstream deliveries for up to 3 days. Unmatched webhooks are intentionally dropped.

## Behavior

- `POST /webhooks/resend` receives raw Resend webhooks.
- The raw body is never mutated before forwarding.
- Inbound Resend signatures are verified using the `svix-id`, `svix-timestamp`, and `svix-signature` headers.
- Routing defaults to the sender domain extracted from `data.from`.
- Matching deliveries are persisted in Postgres before the handler returns `202 Accepted`.
- Resend/Svix duplicate deliveries are deduplicated by `svix-id`.
- Unmatched webhooks return `204 No Content`.
- Delivery succeeds on any downstream `2xx` response.
- Any non-`2xx` response or network error is retried until the 3-day deadline.
- Permanent failures are logged as errors only after the retry window is exhausted.
- Optional [email intelligence](#email-intelligence) records what every address and recipient domain did, answers `POST /v1/check` before a product mails an address, and watches each sender domain's bounce and complaint rates. It is off unless `INTEL_HASH_KEY` is set.
- Optional [retention](#retention) deletes routed events 30 days (configurable) after their deliveries finished. It is off unless `EVENT_RETENTION_DAYS` is set.

## Endpoints

```text
POST /webhooks/resend
GET  /healthz
GET  /readyz
POST /v1/check            (only with INTEL_HASH_KEY)
GET  /v1/health/sending   (only with INTEL_HASH_KEY)
```

Use `https://<your-domain>/webhooks/resend` as the Resend webhook URL for your deployment.

## Configuration

Configuration is env-var based for Railway.

```bash
DATABASE_URL=postgres://...
PORT=3000
RESEND_WEBHOOK_SECRET=whsec_...
ROUTER_SIGNING_SECRET='generate-a-long-random-string'
DESTINATIONS_JSON='[
  {
    "name": "main-app",
    "url": "https://app.example.com/webhooks/resend",
    "from_domains": ["example.com"]
  }
]'
```

Destination fields:

```json
{
  "name": "main-app",
  "url": "https://app.example.com/webhooks/resend",
  "from_domains": ["example.com"],
  "to_domains": [],
  "event_types": [],
  "catch_all": false
}
```

Matching semantics are additive: if `from_domains`, `to_domains`, and `event_types` are all present, all configured constraints must match. Domain matching is exact after lowercasing and trimming a leading `@`; wildcards are not expanded. Use `catch_all: true` for an intentional catch-all destination.

Destination config is loaded at startup. After a restart or redeploy, retrying jobs use the latest configured URL for their `name`; keep destination names stable when changing URLs.

Optional variables added with email intelligence and retention. Leaving all of them unset keeps the behaviour above unchanged.

| Variable | Default | Meaning |
| --- | --- | --- |
| `INTEL_HASH_KEY` | unset (off) | Turns on email intelligence. Key for HMAC-SHA256 of recipient addresses, at least 32 characters. Never change it once set: hashes made under another key match nothing. |
| `INTEL_CLIENTS_JSON` | `[]` | Clients of `/v1/*`: `[{"name": "stable", "token_sha256": "<64 hex>"}]`. Requires `INTEL_HASH_KEY`. |
| `ALERT_WEBHOOK_URL` | unset | Where sending-health alerts are POSTed. Requires `INTEL_HASH_KEY`. |
| `INTEL_CHECK_RATE_LIMIT_PER_MINUTE` | `600` | Requests per client per minute on `/v1/*`; more get `429`. |
| `INTEL_DATABASE_MAX_CONNECTIONS` | `3` | Intelligence uses a pool of its own so it cannot take routing's connections. |
| `EVENT_RETENTION_DAYS` | unset (off) | Delete routed events this many days after their deliveries finished. Recommended: `30`. |

Only the SHA-256 of a client token is configured. Generate a token and its hash with:

```bash
token="$(openssl rand -hex 32)"
printf '%s' "$token" | shasum -a 256 | cut -d' ' -f1
```

## Outbound delivery verification

Downstream destinations should verify router-owned signatures instead of Resend signatures, because retries may happen hours or days after the original Resend delivery.

Forwarded requests include:

```text
x-resend-router-delivery-id
x-resend-router-event-id
x-resend-router-attempt
x-resend-router-destination
x-resend-router-timestamp
x-resend-router-signature
```

The signature is:

```text
base64(hmac_sha256(ROUTER_SIGNING_SECRET, "{timestamp}.{delivery_id}.{event_id}.{destination}.{attempt}.{raw_body}"))
```

The header value is prefixed with `v1,`.

## Email intelligence

The router sees every Resend event for the account, including the ones it does not forward. With `INTEL_HASH_KEY` set it remembers what they say, so that products can ask before they mail an address.

### What is recorded

After routing (which is unchanged), every verified webhook leaves one row per recipient in `intel_facts`: event type, sender domain, recipient domain, recipient hash, Resend email id, bounce type and subtype, the event's own time (`created_at`) and the receive time. Facts are deduplicated on `svix-id`. Unmatched events are still not forwarded and their raw body is still not stored.

Recording never blocks routing: it runs after the event is stored and queued, has a 3-second limit, and errors are logged, not returned to Resend.

In the same transaction as the fact, the router keeps current:

- **Per address** (`intel_addresses`, by hash): delivered, hard bounces, soft bounces, complaints, first seen, last event, last hard bounce, suppressions, and a state: `ok`, `bounced` (a hard bounce, or Resend suppressed the address), `complained` (permanent). A delivery that happens after the last hard bounce and the last suppression returns a `bounced` address to `ok`.
- **Per recipient domain** (`intel_domains`): the same counters, the number of distinct addresses and of distinct hard-bounced addresses, and a state (`ok`, `suspect`, `blocked`) with its source (`learned`, `list`, `manual`).
- **Per sender domain and UTC day** (`intel_sender_daily`): sent, delivered, hard bounces, soft bounces, complaints.

`email.bounced` with bounce type `Permanent` (or a missing or unknown type, since Resend documents `email.bounced` as a permanent rejection) is a hard bounce; `Transient`, `Temporary` and `Undetermined` are soft. `email.suppressed` (Resend refused to send because the address is on the account's suppression list, which only happens after a bounce or complaint) marks the address `bounced`, so `/v1/check` answers `address_hard_bounced` with `hard_bounces` possibly 0. It is address state only: it is not a send, does not count in the sender's numbers or bounce rate, and does not feed the domain learning rule. `email.received` (inbound) and non-email events are kept as facts but change no counter.

On first start with intelligence on, the facts are backfilled once from the existing `webhook_events` rows.

**No address is stored or logged in clear.** Addresses are normalised (trimmed, display name removed, lowercased, domain IDNA-encoded) and stored as hex HMAC-SHA256 under `INTEL_HASH_KEY`. Domains are stored in clear.

### Lists and learning

- `src/intel/data/disposable_domains.txt` is a snapshot of the public [disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains) list (CC0; source, commit and date are in its header). `src/intel/data/disposable_domains_local.txt` adds our own (`ruutukf.com`, `gotypes.com`). A listed domain, or a subdomain of one, is a throwaway domain.
- `src/intel/data/mailbox_providers.txt` lists large mailbox providers (Gmail, Outlook/Hotmail/Live, iCloud, Yahoo/AOL, Proton, GMX/Web.de, Telia, Tele2/Comhem, Bahnhof, Spray, Glocalnet and others). They are never made `suspect` or `blocked` by learning.
- **Learning rule:** a recipient domain with hard bounces to 2 or more distinct addresses and no delivery ever becomes `suspect`; with 3 or more, `blocked`. One delivery to any address of the domain, or being on the provider list, prevents both. The thresholds are `SUSPECT_AFTER_HARD_BOUNCED_ADDRESSES` and `BLOCK_AFTER_HARD_BOUNCED_ADDRESSES` in `src/intel/learning.rs`.
- Precedence: a manual entry overrides the throwaway list, which overrides learning.

### Blocking or allowing a domain by hand

There is no endpoint yet. Use SQL against the router's database; it takes effect on the next check:

```sql
-- Block a domain (checks for strangers and customers are refused with domain_blocked)
INSERT INTO intel_manual_domains (domain, action, note)
VALUES ('bad.example', 'block', 'why, who, when')
ON CONFLICT (domain) DO UPDATE SET action = EXCLUDED.action, note = EXCLUDED.note;

-- Allow a domain: overrides the throwaway list, learning and the mail-record rules for it
INSERT INTO intel_manual_domains (domain, action, note)
VALUES ('good.example', 'allow', 'why, who, when')
ON CONFLICT (domain) DO UPDATE SET action = EXCLUDED.action, note = EXCLUDED.note;

-- Remove the entry
DELETE FROM intel_manual_domains WHERE domain = 'good.example';
```

Domains are lowercase, without `@` or a trailing dot.

### Mail records

For a domain not seen in the last day, `/v1/check` looks up (2-second limit, cached in `intel_domain_dns`) its MX records, whether it has a null MX, whether the MX hosts resolve (at most 5 are tried, the first by preference), whether the domain itself has an address record, and its SPF record. Answers are cached for a day, except "the domain does not exist" (NXDOMAIN), which is cached for an hour. A failed or timed-out lookup is never a refusal: it gives `domain_unknown` and is not cached.

A domain **cannot receive mail** when it has a null MX, or no MX and no address record, or MX hosts that do not resolve. The **throwaway pattern** is: the only MX is `mail.<the domain>`, the domain itself has no address record, and SPF is a single `ip4` mechanism (plus an optional `all`). It makes an address `risky`, never `refuse` by itself.

### `POST /v1/check`

```text
POST /v1/check
Authorization: Bearer <client token>
Content-Type: application/json

{ "address": "someone@example.com", "purpose": "signup" | "user_sent" | "system" }

200
{ "verdict": "allow" | "risky" | "refuse",
  "reasons": ["address_invalid" | "address_hard_bounced" | "address_complained" |
              "domain_disposable" | "domain_blocked" | "domain_suspect" | "domain_no_mail" |
              "domain_throwaway_pattern" | "domain_unknown"],
  "address": { "known": true, "delivered": 0, "hard_bounces": 1, "complaints": 0,
               "last_hard_bounce_at": "2026-11-29T14:31:00Z" },
  "domain": { "name": "example.com", "state": "ok" | "suspect" | "blocked", "listed": false,
              "delivered": 0, "hard_bounces": 1 } }

401  missing or wrong token
```

Also: `400` for a body that is not `{address, purpose}`, `413` for a body over 4 KiB, `429` (with `Retry-After: 60`) over the per-client rate limit. An address over 320 characters is `address_invalid` with no further work (its `domain.name` is empty). `last_hard_bounce_at` is `null` when there was none. For an invalid address, `domain.name` is the best-effort part after the last `@` (possibly empty). `domain.listed` means "on the throwaway list"; such a domain has `state: "blocked"` and the reason `domain_disposable`.

Verdicts by purpose:

| Purpose | `refuse` | `risky` |
| --- | --- | --- |
| `signup` (a stranger asks us to mail an address), `user_sent` (a customer typed the address) | `address_invalid`, `address_hard_bounced`, `address_complained`, `domain_disposable`, `domain_blocked`, `domain_no_mail` | `domain_suspect`, `domain_throwaway_pattern` |
| `system` (mail we owe an existing account) | `address_hard_bounced`, `address_complained` | never |

Anything else is `allow`; the reasons are listed either way. The call answers within 3 seconds. If the database is unavailable or the check runs out of time, everything that needs the database or DNS fails open with `domain_unknown`, but the bundled throwaway list still applies: a listed domain gets `domain_disposable` and is refused for `signup` and `user_sent` (manual entries cannot be read then, so this includes a listed domain allowed by hand); anything else is `allow`. Each check is logged with the client's name, purpose, verdict, reasons and domain, never the address.

### Sending health

`GET /v1/health/sending` (same bearer tokens) returns, per sender domain, for the last 24 hours (exact, from the facts by event time) and the last 7 UTC days (from the daily table): `sent`, `delivered`, `hard_bounces`, `complaints`, `sends`, `hard_bounce_rate`, `complaint_rate`. Rates divide by `sends = max(sent, delivered + hard_bounces)`, so they stay meaningful if the webhook is not subscribed to `email.sent`; a rate is `null` when `sends` is 0.

Every 5 minutes the router checks the 7-day numbers. When a sender domain has at least 20 sends and a hard-bounce rate above 2% or a complaint rate above 0.05% (constants in `src/intel/health.rs`; set at about half of what Resend is understood to tolerate), it logs one `error` line per domain per UTC day with the numbers, and if `ALERT_WEBHOOK_URL` is set, POSTs:

```json
{ "type": "sending_health.threshold_exceeded", "id": "<uuid>", "day": "2026-11-29",
  "sender_domain": "stable.se", "window_days": 7, "sends": 120, "delivered": 115,
  "hard_bounces": 5, "complaints": 0, "hard_bounce_rate": 0.0417, "complaint_rate": 0.0,
  "thresholds": { "min_sends": 20, "hard_bounce_rate": 0.02, "complaint_rate": 0.0005, "window_days": 7 } }
```

The POST is signed like a forwarded delivery (same headers and signature input, with `delivery_id` = `event_id` = the alert id, `destination` = `sending-health-alert`, `attempt` = `1`). An alert that does not get a `2xx` is retried every few minutes for the rest of the day. Neither the log line nor the alert contains addresses.

## Retention

With `EVENT_RETENTION_DAYS` set, an hourly job deletes a routed event (raw body and headers), its delivery jobs and their attempts once every job of the event has `succeeded` or `failed` and the last one completed more than that many days ago. Events with a job still queued or retrying are kept. When intelligence is on, retention waits until the backfill has read the events.

Whenever intelligence is on, the same hourly job also keeps its own tables small (no variable needed):

- facts older than 395 days (by event time) are deleted (`INTEL_RETENTION_DAYS` in `src/intel/prune.rs`),
- an address row with no event for 395 days is deleted,
- a DNS cache row neither read nor refreshed for 30 days is deleted (`DNS_CACHE_IDLE_DAYS`).

Domain rows, the daily sender numbers and alerts are kept.

## Railway deployment

1. Create a Railway project.
2. Add a Postgres service.
3. Deploy this repository as a service.
4. Set env vars from `.env.example`.
   - Set `RAILWAY_DEPLOYMENT_DRAINING_SECONDS=60` so in-flight delivery workers can drain on deploys/restarts.
5. Configure your custom domain, e.g. `resend-router.example.com`.
6. Point Resend webhooks at `https://<your-domain>/webhooks/resend`.

Migrations are embedded and run on startup. They are additive, so a new version can migrate while the old one still serves. From the email-intelligence version on, the router also starts on a database that has migrations it does not know, so later rollbacks work.

Rolling back to a build from before email intelligence: such a build refuses to start (`VersionMissing`) while `_sqlx_migrations` lists the intelligence migrations (version 2 and later). Remove those rows first; the new tables and columns can stay, and the migrations run again harmlessly on the next roll forward (they are idempotent):

```sql
DELETE FROM _sqlx_migrations WHERE version >= 2;
```

## Local development

```bash
TEST_DATABASE_URL=postgres://user:pass@localhost:5432/resend_router_test cargo test
cargo run
```

The integration tests in `tests/` need `TEST_DATABASE_URL`: each test creates a schema of its own in that database, migrates it, and drops it afterwards. DNS is stubbed in tests.

The app requires `DATABASE_URL`, `RESEND_WEBHOOK_SECRET`, `ROUTER_SIGNING_SECRET`, and `DESTINATIONS_JSON` to start.
