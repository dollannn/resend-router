# resend-router

Durable Resend webhook router for cases where Resend cannot scope webhook delivery by domain.

The service receives every Resend webhook, verifies the Resend/Svix signature, routes matching events to configured destinations, and retries failed downstream deliveries for up to 3 days. Unmatched webhooks are intentionally dropped.

## Behavior

- `POST /webhooks/resend` receives raw Resend webhooks.
- The raw body is never mutated before forwarding.
- Inbound Resend signatures are verified using the `svix-id`, `svix-timestamp`, and `svix-signature` headers.
- Routing defaults to the sender domain extracted from `data.from`.
- Matching deliveries are persisted in Postgres before the handler returns `202 Accepted`.
- Resend/Svix duplicate deliveries are deduplicated by `svix-id` (while the event is kept; see [retention](#retention)).
- Unmatched webhooks return `204 No Content`.
- The events of the router's own [alert mail](#sending-health) are stored (`202`) but match no destination and are never forwarded.
- Delivery succeeds on any downstream `2xx` response.
- Any non-`2xx` response or network error is retried until the 3-day deadline.
- Permanent failures are logged as errors only after the retry window is exhausted.
- Optional [email intelligence](#email-intelligence) records what every address and recipient domain did, answers `POST /v1/check` before a product mails an address, and watches each sender domain's bounce and complaint rates. It is off unless `INTEL_HASH_KEY` is set.
- Optional [retention](#retention) deletes routed events a number of days (recommended: 30) after their deliveries finished. It is off unless `EVENT_RETENTION_DAYS` is set.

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
  "catch_all": false,
  "signing_secret_env": "MAIN_APP_SIGNING_SECRET"
}
```

`signing_secret_env` is optional: the name of the environment variable that holds this destination's own signing secret (see [Outbound delivery verification](#outbound-delivery-verification)). Without it the destination is signed with `ROUTER_SIGNING_SECRET`, exactly as before.

Matching semantics are additive: if `from_domains`, `to_domains`, and `event_types` are all present, all configured constraints must match. Domain matching is exact after lowercasing and trimming a leading `@`; wildcards are not expanded. Use `catch_all: true` for an intentional catch-all destination.

Destination config is loaded at startup. After a restart or redeploy, retrying jobs use the latest configured URL for their `name`; keep destination names stable when changing URLs.

Optional variables added with email intelligence and retention. Leaving all of them unset keeps the behaviour above unchanged.

| Variable | Default | Meaning |
| --- | --- | --- |
| `INTEL_HASH_KEY` | unset (off) | Turns on email intelligence. Key for HMAC-SHA256 of recipient addresses, at least 32 characters after surrounding whitespace is trimmed (as it is for the token digests). Never change it once set: hashes made under another key match nothing. The first start with intelligence on stores a check value made with the key (`intel_key_check`, 16 hex characters of an HMAC of a fixed text); a later start with a different key logs one `error` and runs with intelligence off (routing is unaffected), and an operator command refuses with exit code 1. |
| `INTEL_CLIENTS_JSON` | `[]` | Clients of `/v1/*`: `[{"name": "stable", "token_sha256": "<64 hex>"}]`. Requires `INTEL_HASH_KEY`. |
| `ALERT_WEBHOOK_URL` | unset | Where sending-health alerts are POSTed. Requires `INTEL_HASH_KEY`. |
| `ALERT_EMAIL_TO` | unset | Sending-health alerts by email: one or more plain addresses, comma-separated (at most 50). Requires `INTEL_HASH_KEY`, `ALERT_EMAIL_FROM` and `ALERT_RESEND_API_KEY`: all three or none. |
| `ALERT_EMAIL_FROM` | unset | The alert mail's sender, `alerts@your-domain` or `Name <alerts@your-domain>`, on a domain verified at Resend. |
| `ALERT_RESEND_API_KEY` | unset | Resend API key (`re_...`) the alert mail is sent with; a sending-access key is enough. |
| `ALERT_EMAIL_TEST` | unset | Optional marker (letters, digits, `-`, `.`, at most 40 characters, for example a date): sends one test mail per marker; see "Checking the set-up". |
| `INTEL_CHECK_RATE_LIMIT_PER_MINUTE` | `600` | Requests per client per minute on `/v1/*`; more get `429`. |
| `INTEL_DATABASE_MAX_CONNECTIONS` | `6` | Intelligence uses a pool of its own so it cannot take routing's connections; the recorder (up to four events at once), the maintenance task and the checks share it. |
| `EVENT_RETENTION_DAYS` | unset (off) | Delete routed events this many days after their deliveries finished. Recommended: `30`. |

A wrong value in any of these never stops the router: it logs one `error` naming the variable (never its value) and starts with that feature off, or with the default for the two numbers. (A short or blank key, malformed clients JSON, `INTEL_CLIENTS_JSON`, `ALERT_WEBHOOK_URL` or an `ALERT_EMAIL_*`/`ALERT_RESEND_API_KEY` variable without the key, a URL that is not http(s), only one or two of the three alert-email variables (the `error` names the first one missing), an address that is not one, a key that does not start with `re_`, an `ALERT_EMAIL_TEST` marker that is not one or is set without the three, a bad number.) Only the variables the router needed before still stop startup. If the DNS resolver cannot be built, mail-record checks are off (`domain_unknown`); if the intelligence tables cannot be prepared within 10 seconds (lock and statement timeouts included), or the key check cannot be read, routing starts at once without intelligence and the router retries both in the background (after 1 s, then twice as long each time up to 5 minutes, without end), logging each failure at `warn` (`email intelligence could not start` / `still could not start`) and `email intelligence started after retrying; N webhooks routed before intelligence was ready` at `info` when they pass; from then on intelligence is on as if it had started with the router. Those N webhooks were answered as usual (routed, or dropped when unmatched) but left no intelligence fact; they are counted, not kept or replayed. If intelligence never comes on, the count is logged once when the router stops retrying: at shutdown, or when the key check finds a different key. A key that does not match the stored check value is final: never retried, never recorded over (see "The hash key").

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
base64(hmac_sha256(secret, "{timestamp}.{delivery_id}.{event_id}.{destination}.{attempt}.{raw_body}"))
```

The header value is prefixed with `v1,`. `secret` is the destination's own secret when it names one (`signing_secret_env`), otherwise `ROUTER_SIGNING_SECRET`. The input, the headers and the body are the same either way.

**A receiver must compare the signed destination name with its own.** `{destination}` is part of the signed input and arrives in `x-resend-router-destination`; a receiver that does not check that it equals its own name accepts a delivery meant for another destination signed with the same secret. With the shared `ROUTER_SIGNING_SECRET`, every product that holds it can forge a delivery for every other product's receiver unless the receivers compare that name. A destination with a secret of its own removes the shared secret from that product.

### Giving a destination its own secret

1. Generate a random secret of at least 32 characters for the destination.
2. Give it to the product's receiver first, accepting both the shared and the new secret for the changeover (and checking the destination name, above).
3. Add a variable to the router's service, for example `COMPACT_SIGNING_SECRET`, holding the secret.
4. Add `"signing_secret_env": "COMPACT_SIGNING_SECRET"` to that destination in `DESTINATIONS_JSON`, and deploy. From then on every attempt, retries of older deliveries included, is signed with the new secret. The startup log line `destinations configured` lists the destinations with a secret of their own (names only).
5. Remove the shared secret from the product.

The variable's name must be uppercase and end in `_SIGNING_SECRET` (for example `COMPACT_SIGNING_SECRET`); that keeps out the router's own secrets, `PATH`, `RAILWAY_*`, `PG*`, and a secret pasted into the field by mistake. `ROUTER_SIGNING_SECRET` itself is refused (leave the field out for the shared secret). The variable is read at startup. If the name breaks the rule, or the variable is not set, is blank, is shorter than 32 characters or has whitespace around it, the router does not start: it exits with a configuration error naming the destination and (only when the name follows the rule) the variable, never the value or its length, as it does for a short `ROUTER_SIGNING_SECRET`. A key the router does not know in a destination (for example a misspelt `signing_secret_var`) does not stop the start, so that a rollback from a later build still comes up, but it is logged at `error` at every start: such a destination stays on the shared secret, and its receiver rejects everything. Railway keeps the previous deployment serving only if the service has a healthcheck path (`/readyz`): with one, a deployment that never answers it is marked failed and traffic stays on the old one; without one, the old deployment is removed when the new one starts, and the new one crashes and restarts (up to 10 times by default) while no deliveries are made. Webhooks Resend sends meanwhile are retried by Resend. Set a healthcheck before relying on this. Rolling back to a build without this feature ignores `signing_secret_env` and signs that destination with the shared secret again, which its receiver then rejects.

**Removing or renaming a destination that has its own secret loses its queued deliveries.** Deliveries already queued for a name that is no longer configured go to their stored URL signed with `ROUTER_SIGNING_SECRET` (the router no longer knows which secret that name had), and a receiver that accepts only its own secret rejects them until they fail. Keep the destination, under its name and with its secret, until its queued and retrying deliveries have drained (`SELECT count(*) FROM delivery_jobs WHERE destination_name = '...' AND status IN ('queued', 'delivering', 'retrying')` is 0); the router's log line "destination missing from current config" says the same.

## Email intelligence

The router sees every Resend event for the account, including the ones it does not forward. With `INTEL_HASH_KEY` set it remembers what they say, so that products can ask before they mail an address.

### What is recorded

Routing is unchanged and comes first. The handler then hands the verified event to a bounded in-memory queue (8,192 events) without waiting and answers at once; a background task records up to 4 events at a time. When the queue is full the fact is dropped and counted (one `warn` a minute at most, and `recording.dropped_since_start` in `GET /v1/health/sending`); a fact lost while recording (a database error, a lock or statement timeout, the 3-second limit) is logged and counted there too. Every connection of the intelligence pool has a 5-second statement timeout and a 2-second lock timeout, so a check or a recording that gave up cannot leave its statement holding a connection; a panic while recording is contained; on shutdown the task keeps recording for up to 5 seconds. On the development machine it records about 2,000 events a second (`tests/recorder_throughput.rs`). Recording errors are logged, never returned to Resend.

Only events that carry a signal leave a fact: `email.sent`, `email.delivered`, `email.bounced`, `email.complained`, `email.suppressed`. Opens, clicks, delays, failures, scheduling, inbound mail (`email.received`) and non-email events leave nothing. Neither do the events of the router's own alert mails (see [Sending health](#sending-health)), so an alert mail that bounces cannot count against its sender domain. An event is one only when all of these hold: alert email is configured, it carries the Resend tag `resend_router` = `sending_health_alert`, its From address is `ALERT_EMAIL_FROM`'s (ignoring case), and every recipient is in `ALERT_EMAIL_TO`, including any cc or bcc the event shows (the webhook body normally carries neither). The tag alone proves nothing, since any product can set it: any other event is recorded and counted as usual. A fact (`intel_facts`, one row per event, deduplicated on `svix-id`) holds the event type, sender domain, recipient domain and hash, Resend email id, bounce type and subtype, the event's own time (`created_at`), the receive time, and the number of recipients. Unmatched events are still not forwarded and their raw body is not stored.

In the same transaction:

- **Per sender domain and UTC day** (`intel_sender_daily`): sent, delivered, hard bounces, soft bounces, complaints. Counted once per event.
- **Per address** (`intel_addresses`, by hash) and **per recipient domain** (`intel_domains`), only when the event has exactly one recipient. With several, Resend does not say which one bounced or complained, so nothing is learned about any of them.
  - Address: delivered, hard bounces, soft bounces, complaints, suppressions, first seen, last event, last delivery, last hard bounce, and a state: `ok`, `bounced` (a hard bounce, or Resend suppressed the address), `complained` (permanent). A hard bounce or suppression older than the address's last delivery does not make it `bounced`; a delivery after the last hard bounce and the last suppression returns it to `ok`. The result does not depend on the order the events arrive in.
  - Domain: the same counters, the number of addresses seen, and the learned state (below).

Only bounce type `Permanent` is a hard bounce. `Transient`, `Temporary` and `Undetermined` are soft; a missing or other type is soft too, with one `warn` per type value per day. `email.suppressed` (Resend refused to send because the address is on the account's suppression list, which only happens after a bounce or complaint) marks the address `bounced`, so `/v1/check` answers `address_hard_bounced`, possibly with `hard_bounces` 0. It is address state only: not a send, not in the sender's numbers or bounce rate, not in the learning rule.

On first start with intelligence on, facts are backfilled once from the existing `webhook_events` rows.

**No address is stored or logged in clear.** Addresses are normalised (trimmed, display name removed, lowercased, domain IDNA-encoded) and stored as hex HMAC-SHA256 under `INTEL_HASH_KEY`. Domains are stored in clear. Text taken from an address that does not parse is never logged, stored or returned.

### The hash key

`INTEL_HASH_KEY` is the only way from an address to its records: every address is stored as an HMAC under it. **The key lives only in the service's variables. Losing it loses every learned address** (the rows remain, matching nothing, until they age out), and nothing in the database can bring it back. Keep a copy where the service's other secrets are kept.

The first start with intelligence on records a check value of whatever key is set then (`intel_key_check`). A later start with another key logs, once:

```text
ERROR ... INTEL_HASH_KEY is not the key the stored intelligence data was made with (its check value differs); intelligence is off, routing is unaffected
```

and runs with intelligence off (`/v1/check` and `/v1/health/sending` answer 404); operator commands refuse with exit code 1 and change nothing, not even the schema. So a key that was mistyped at the first start and corrected later leaves intelligence off: the stored check value is the mistyped key's.

The one way to reset it is to delete the check value, after which the next start records the key set then:

```sql
DELETE FROM intel_key_check;
```

Do that only when the key that made the stored data is gone for good. Everything hashed under the old key stays unreadable for ever: no check, no forget can match it. Either forget what cannot be matched (`forget-bounces` over the time the old key was in use, while its facts are still kept, 35 days), or accept that it ages out (facts after 35 days, addresses after 395 days without an event).

### Lists and learning

- `src/intel/data/disposable_domains.txt` is a snapshot of the public [disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains) list (CC0; source, commit and date are in its header). `src/intel/data/disposable_domains_local.txt` adds our own (`ruutukf.com`, `gotypes.com`).
- **A listed domain also covers its subdomains.** That matters for the shared-suffix entries in the snapshot, which are dynamic-DNS or free-subdomain services: `mooo.com`, `chickenkiller.com`, `us.to`, `uk.to`, `co.cc` and `cu.cc` list every `*.mooo.com` and so on. A real mail domain under one of them needs a manual allow for that subdomain (below).
- `src/intel/data/mailbox_providers.txt` lists large mailbox providers (Gmail, Outlook/Hotmail/Live, iCloud, Yahoo/AOL, Proton, GMX/Web.de, Telia, Tele2/Comhem, Bahnhof, Spray, Glocalnet and others). Learning never makes them `suspect` or `blocked`.
- **Learning rule** (`src/intel/learning.rs`). Learning alone never refuses:
  - a recipient domain with hard bounces to **2** or more distinct addresses within the last **30 days**, and no delivery ever, is `suspect` (verdict `risky`);
  - it is `blocked` only with **3** or more such addresses, no delivery ever, **and** mail records that show the throwaway shape (below). If the shape is unknown it is `suspect`, unless it was already `blocked` with a known shape: it stays `blocked` until a known shape says otherwise. (A check that refuses for another reason does not look the shape up, so the maintenance task looks up a blocked domain whose cached lookup is no longer fresh: at most 25 a run, least recently tried first, a failed lookup counting as a try (`intel_dns_refresh`), so domains whose DNS keeps failing cannot keep the others from their turn.)
  - one delivery to any address of the domain, or being on the provider list, keeps it `ok`;
  - only each address's last hard bounce within the window counts, so a learned state ends at the latest 30 days after the last one counted. The maintenance task re-applies the rule to learned domains every 5 minutes.
  - Every change of a domain's learned state is logged at `warn` with the domain and the counts; `GET /v1/health/sending` lists the domains currently `suspect` or `blocked`.
  - The thresholds are `SUSPECT_AFTER_HARD_BOUNCED_ADDRESSES`, `BLOCK_AFTER_HARD_BOUNCED_ADDRESSES` and `LEARNING_WINDOW_DAYS`.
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

-- Allow one real mail domain under a listed shared suffix, leaving the rest listed
INSERT INTO intel_manual_domains (domain, action, note)
VALUES ('family.mooo.com', 'allow', 'why, who, when')
ON CONFLICT (domain) DO UPDATE SET action = EXCLUDED.action, note = EXCLUDED.note;

-- Remove an entry
DELETE FROM intel_manual_domains WHERE domain = 'good.example';
```

Domains are lowercase, without `@` or a trailing dot. A manual entry applies to exactly that domain. When the database cannot be reached, `/v1/check` cannot read manual entries and refuses a listed domain even if it was allowed by hand.

### Undoing what the router learned

A provider that rejects our mail for a few hours makes many good addresses hard bounce, and the router then refuses them for up to 395 days. The records are under a keyed digest, so SQL cannot find one address. Two subcommands of the same binary undo it. They run inside the service, with its variables, for example `railway ssh` into the service and then:

**Never run the bare `resend-router` (without a subcommand) in the service's container.** That starts a second router next to the running one. It binds the port before anything else, so it stops at once with "address in use", before it connects to the database or a worker claims a delivery; still, type a subcommand only.

```bash
# See what forgetting the bounces of a time range would change (nothing is written):
resend-router forget-bounces --from 2026-11-28T10:00:00Z --to 2026-11-28T14:00:00Z \
  --reason "provider X rejected all mail, ticket 123" --dry-run
# ...and do it:
resend-router forget-bounces --from 2026-11-28T10:00:00Z --to 2026-11-28T14:00:00Z \
  --reason "provider X rejected all mail, ticket 123"

# Forget one address. Type it at the prompt (your terminal shows it while you type; the router
# never prints or logs it), or read it from a file you then delete. Never `echo addr |`: that
# puts it in the shell history. It is never a command-line argument.
resend-router forget-address --reason "the person asked by mail, ticket 456"
resend-router forget-address --reason "ticket 456" < /tmp/address.txt
```

A range longer than 7 days is refused unless `--allow-long-range` is given: there is no undo.

- `forget-bounces` forgets the hard bounces and suppressions whose event time is in `[from, to)`: an address is set back to what its other events say (`ok`, unless a hard bounce or suppression outside the range is not followed by a delivery; a complaint stays), its counters lose the forgotten ones, and so does its domain's. It also corrects addresses whose last bounce is in the range when the facts themselves are already gone (facts are kept 35 days); a bounce older than the facts cannot be dated any more and does not keep an address refused. The facts stay (so a replayed webhook is still a duplicate) and are marked forgotten, so running the same range again changes nothing. A bounce webhook from the range that arrives later (Resend retries for a while) is learned as usual; run the command again then.
- `forget-address` is un-learning, not erasure. It deletes the address's row, unlinks its facts from it (the rows stay, without the digest and without Resend's email id; the svix id stays, for deduplication), and takes its bounces and complaints out of its domain's counters. The domain keeps the address's deliveries: that mail was once delivered at the domain is not personal once the address row is gone, and removing it could make the domain `suspect` or `blocked` for everyone else there. **It does not remove** the routed events in `webhook_events`, whose raw bodies hold the address in clear: they are kept for ever unless `EVENT_RETENTION_DAYS` is set, which deletes them that many days after their deliveries finished. Nor does it remove anything at Resend, or what the destinations received.
- **Domain learning is recomputed, not cleared.** The learning rule reads only per-address facts (each address's last hard bounce within 30 days, the domain's deliveries), so once those are corrected the rule gives exactly the state the remaining events justify, and what other, real bounces taught is kept. A domain blocked only by the outage's bounces is `ok` again.
- Each run prints its counts, logs one `warn` line (`operator forgot learned email intelligence`, with the counts and the reason) and writes one row to `intel_audit` with the counts and the reason; `--dry-run` writes no row. Neither ever holds an address or a digest; a reason containing `@` or 32 hex digits in a row is refused. `--reason` is required, at most 500 characters.
- Also remove the addresses from Resend's suppression list. Otherwise Resend keeps refusing to send to them, each attempt is an `email.suppressed` event, and the router learns them as bounced again.

### Mail records

For `signup` and `user_sent`, `/v1/check` looks up a domain's mail records when it has no fresh cached result and the answer could still change the verdict (cached in `intel_domain_dns`): MX records, whether the MX is null, whether the MX hosts resolve (the first 5 by preference are tried), whether the domain itself has an A or AAAA record, and its SPF record. `system` never looks up (nothing DNS shows can change its verdict) but uses a fresh cached result. Nor does a verdict that is already `refuse` without DNS (DNS only adds reasons): a listed throwaway domain, a domain blocked by hand or learned as blocked, an address that hard bounced or complained, an invalid address. These are answered at once, without starting a lookup.

A check waits at most **0.9 seconds** for DNS. Each lookup runs in a task of its own and may outlive its check. The resolver tries each query for 250 ms and retries up to 5 times, so a lost packet costs 250 ms and a resolver that answers normally is judged within the check, while a slow one gets up to 1.5 s per first-round query (MX, A, AAAA and TXT, at the same time) and per MX host, and 3 seconds for the whole lookup (at most 5 MX hosts; 10 seconds for any resolver). A lookup still running after 0.9 s is not abandoned: the check answers with what it knows (`domain_unknown`), and the lookup caches its result when it finishes, so the person who tries again, or the next signup from the domain, gets the full verdict. (A name server that never answers within 250 ms per packet is never answered; one that, like a recursive resolver, answers a retry once its work is done, is.) Checks of one domain share one lookup: a bulk invite of 100 addresses at one uncached domain makes one lookup, and every check gets its result. At most 32 lookups run at once; a lookup that finds no slot free waits for one (the check waits only within its 0.9 s and then answers `domain_unknown`, the lookup goes on). At most 256 domains are running or waiting for checks; beyond that a check answers `domain_unknown` at once. The maintenance task's re-lookups of blocked domains have a ceiling of their own (25) and take none of those 256. A result is cached after it is handed to the waiting checks: the answer never waits for the write.

Every fact is three-valued: yes, no, or unknown. A fact is "no" only on an authoritative negative answer (NXDOMAIN, or NOERROR without records of that type); A and AAAA are queried separately, and "no address record" needs both to say no. Any other error or a timeout makes the fact unknown. More than five MX hosts of which the first five do not resolve is unknown, not "does not resolve". **An unknown fact never contributes to a refusal or to the throwaway shape**; it gives `domain_unknown`.

- A domain **cannot receive mail** when it has a null MX, or no MX and no address record, or MX hosts none of which resolves.
- The **throwaway shape** is: the only MX is `mail.<the domain>`, the domain itself has no address record, and SPF is a single `ip4` mechanism (plus an optional `all`). It makes an address `risky`, never `refuse` by itself; it is also the condition for a learned `blocked`.
- A result that leads to a refusal, or contains an unknown fact, is cached for 15 minutes; a clean positive result for a day. A lookup that failed entirely (every query) leaves no cache row. At most 5 MX names and 512 characters of SPF are stored per domain.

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

Authentication and the per-client rate limit run before the body is read. Also: `413` for a body over 4 KiB (refused before it is read), `400` for a body that is not `{address, purpose}`, `429` (with `Retry-After: 60`) over the rate limit. An address over 320 bytes is `address_invalid` with no further work. `last_hard_bounce_at` is `null` when there was none. For an invalid address, `domain.name` is the domain only if it normalises, otherwise empty. `domain.listed` means "on the throwaway list"; such a domain has `state: "blocked"` and the reason `domain_disposable`.

Verdicts by purpose:

| Purpose | `refuse` | `risky` |
| --- | --- | --- |
| `signup` (a stranger asks us to mail an address), `user_sent` (a customer typed the address) | `address_invalid`, `address_hard_bounced`, `address_complained`, `domain_disposable`, `domain_blocked`, `domain_no_mail` | `domain_suspect`, `domain_throwaway_pattern` |
| `system` (mail we owe an existing account) | `address_hard_bounced`, `address_complained` | never |

Anything else is `allow`; the reasons are listed either way.

**Time: the call answers within 1.2 seconds.** That is part of the contract. Callers should allow it **1.5 seconds** in total and fail open after that (send the mail); the router never needs longer than 1.2 s, so a caller's give-up is for network trouble, not for a slow verdict. Inside the 1.2 s: 1.1 s for everything after authentication, of which at most 0.9 s waiting for DNS (above).

If the database is unavailable or the check runs out of time, everything that needs the database or DNS fails open with `domain_unknown`, but the bundled throwaway list still applies: a listed domain gets `domain_disposable` and is refused for `signup` and `user_sent`. Each check is logged with the client's name, purpose, verdict, reasons and domain, never the address.

### Sending health

`GET /v1/health/sending` (same bearer tokens) returns, per sender domain, for the last 24 hours (exact, from the facts by event time) and the last 7 UTC days (from the daily table): `sent`, `delivered`, `hard_bounces`, `complaints`, `sends`, `hard_bounce_rate`, `complaint_rate`. Rates divide by `sends = max(sent, delivered + hard_bounces)`, so they stay meaningful if the webhook is not subscribed to `email.sent`; a rate is `null` when `sends` is 0. It also returns `learned_domains`: each recipient domain whose learned state is `suspect` or `blocked`, with its distinct hard-bounced addresses in the window, deliveries, and when the state last changed; and `recording`: `dropped_since_start` (facts dropped since this process started: the queue was full, or recording failed) and `pending`.

Every 5 minutes the router checks the 7-day numbers. When a sender domain has at least 20 sends and a hard-bounce rate above 2% or a complaint rate above 0.05% (constants in `src/intel/health.rs`; set at about half of what Resend is understood to tolerate), it logs one `error` line per domain per UTC day with the numbers, and if `ALERT_WEBHOOK_URL` is set, POSTs:

```json
{ "type": "sending_health.threshold_exceeded", "id": "<uuid>", "day": "2026-11-29",
  "sender_domain": "stable.se", "window_days": 7, "sends": 120, "delivered": 115,
  "hard_bounces": 5, "complaints": 0, "hard_bounce_rate": 0.0417, "complaint_rate": 0.0,
  "thresholds": { "min_sends": 20, "hard_bounce_rate": 0.02, "complaint_rate": 0.0005, "window_days": 7 } }
```

The POST is signed like a forwarded delivery (same headers and signature input, with `delivery_id` = `event_id` = the alert id, `destination` = `sending-health-alert`, `attempt` = `1`). An alert that does not get a `2xx` is retried every few minutes for the rest of the day. Neither the log line nor the alert contains addresses.

**Alerts by email.** With `ALERT_EMAIL_TO`, `ALERT_EMAIL_FROM` and `ALERT_RESEND_API_KEY` set, the router also mails each alert itself through Resend's API (`POST https://api.resend.com/emails`), independently of the webhook: either, both or neither may be configured, and one failing does not hold back the other. The mail is plain text, for example `Sending health: compact.se hard bounces 3.1% (7 days)`, with the domain, the 7-day window, sends, hard bounces and complaints with their rates, the two thresholds, one sentence on what it means, and the alert id; never an address, message content or link. It is sent once per alert: every attempt carries the alert id as Resend's `Idempotency-Key`, a `2xx` is recorded in the alert's row (`emailed_at`) and never sent again, even after a restart; anything else (a refusal, a time-out, which is the delivery client's `DELIVERY_TIMEOUT_SECS`) is tried again on the webhook's schedule, every few minutes, for the rest of the alert's UTC day only (Resend keeps a key for 24 hours). At its first tick after midnight, a running router logs one `warn` with how many of the previous day's alert mails were attempted and never confirmed. On shutdown the mail loop stops between sends, and the rest is tried again after the restart. An alert raised earlier the same day, before the mail was configured, is mailed too. Changing `ALERT_EMAIL_TO` or `ALERT_EMAIL_FROM` while a mail is unconfirmed makes Resend refuse its retries that day (`409`: the key was used for another message). Each confirmed mail logs `alert email sent` with the alert id and domain; a failed attempt a `warn` with the status, never the key, the recipients or Resend's answer. The mail carries the tag `resend_router` = `sending_health_alert`; its own events (that tag, from `ALERT_EMAIL_FROM`, to `ALERT_EMAIL_TO` only) leave no fact (see "What is recorded"), so it cannot raise another alert. The start-up line `email intelligence enabled` shows `alert_email=true` or `false`.

**The alert mail's events are never forwarded.** They match no destination, whatever its `from_domains`, `to_domains` or `catch_all` say, so no product receives events about a mail it never sent. They are still stored as received in `webhook_events`, raw body included, and so with the operator's address in it, for the event-retention period (`EVENT_RETENTION_DAYS`; kept when it is unset), with no delivery. That is what deduplicates their replays. When one is a bounce, a suppression (Resend suppresses an address after it hard-bounces) or a complaint, the router logs one `warn` with a fixed message (`the router's alert mail bounced: an ALERT_EMAIL_TO address may not receive alerts` for a bounce or a suppression, `... was reported as spam ...` for a complaint) and the tag only, never the address, so a dead operator address gets noticed.

**Checking the set-up.** A wrong From domain (`403`) or a revoked key (`401`) would otherwise show only when the first real alert fires. To check the set-up, also set `ALERT_EMAIL_TEST` to a marker, for example today's date, and deploy. Within seconds of start-up when intelligence is on (at the maintenance task's first tick, after the one-time backfill on the very first start; if intelligence's start had to be retried, at the first 5-minute tick after it comes on), the router sends one test mail. The mail, `Sending health alerts are set up (test)`, goes to `ALERT_EMAIL_TO`. The test runs in the maintenance task, beside the server, so it cannot delay start-up or routing. It goes through the alerts' own path (client, time-out and tag, so its events are kept out of the counts and out of routing like an alert's), with `Idempotency-Key` = `alert-test-<marker>`. Its three plain-text lines say it is a test and what a real alert contains; they hold no address. A `2xx` records the marker (`intel_alert_email_tests`) and logs `alert test email sent`. A recorded marker never sends again, across restarts: change the marker to test again. A failure logs one `warn` (`alert test email failed`, with the status and its kind, such as `refused: key or sender`) and is retried every few minutes, at most 5 times. After that the router logs `alert test email given up` and tries again only after a restart. The marker can stay set.

## Retention

Retention is gentle: it starts no earlier than 3 minutes after startup (the first run is at the first maintenance tick after that, about 5 minutes in), runs hourly, deletes in batches of 100 with a 500 ms pause between full batches, and stops between batches when shutdown starts.

- **Routed events**, with `EVENT_RETENTION_DAYS` set: an event (raw body and headers), its delivery jobs and their attempts are deleted once every job has `succeeded` or `failed` and the last one completed more than that many days ago. Events with a job still queued or retrying are kept. With `INTEL_HASH_KEY` set, event retention waits until the backfill has really finished once (its marker row), even when intelligence could not start. **Deduplication of a replayed Resend event (same `svix-id`) lasts only as long as its event is kept**: a replay after that is stored and forwarded again.
- **Intelligence tables**, whenever intelligence is on (no variable): facts older than 35 days by event time (`FACT_RETENTION_DAYS` in `src/intel/prune.rs`; deduplication of facts lasts as long), address rows with no event for 395 days (`ADDRESS_RETENTION_DAYS`), and DNS cache rows neither read nor refreshed for 30 days (`DNS_CACHE_IDLE_DAYS`). The marks of forgotten facts go with their facts. Domain rows, the daily sender numbers, alerts (with when their mail was attempted and confirmed, `email_attempted_at` / `emailed_at`; never the recipients), the confirmed test-mail markers (`intel_alert_email_tests`) and the audit rows of forget commands (`intel_audit`) are kept.

## Railway deployment

1. Create a Railway project.
2. Add a Postgres service.
3. Deploy this repository as a service.
4. Set env vars from `.env.example`.
   - Set `RAILWAY_DEPLOYMENT_DRAINING_SECONDS=60` so in-flight delivery workers can drain on deploys/restarts.
5. Configure your custom domain, e.g. `resend-router.example.com`.
6. Point Resend webhooks at `https://<your-domain>/webhooks/resend`.

Migrations are embedded and run on startup. `migrations/` holds only the routing schema.

The email-intelligence tables (`intel_*`) are not sqlx migrations. They are created by `src/intel/schema.rs`, only when `INTEL_HASH_KEY` is set: idempotent steps, applied in one transaction under an advisory lock, recorded in `intel_schema_version`. A deploy without the intelligence variables touches nothing in the database.

Rolling back is redeploying the old version. Older builds know nothing of the `intel_*` tables and ignore them; they can stay, or be dropped by hand once intelligence is no longer wanted. (Only if a pre-release build from commits `46b6df8..d59de42` ever ran against a database: it left `_sqlx_migrations` rows 2–4 and differently shaped `intel_*` tables there, so run `DELETE FROM _sqlx_migrations WHERE version >= 2;` and drop those `intel_*` tables before deploying this version.)

## Local development

```bash
TEST_DATABASE_URL=postgres://user:pass@localhost:5432/resend_router_test cargo test
cargo run
```

The integration tests in `tests/` need `TEST_DATABASE_URL`: each test creates a schema of its own in that database, migrates it, and drops it afterwards. DNS is stubbed in tests.

The app requires `DATABASE_URL`, `RESEND_WEBHOOK_SECRET`, `ROUTER_SIGNING_SECRET`, and `DESTINATIONS_JSON` to start.

## Dependency check

`.github/workflows/deny.yml` runs `cargo deny check` against `deny.toml` on every push to `master`, on pull requests and once a day (05:37 UTC): it fails on any published RustSec advisory (vulnerable, unsound or unmaintained) for any locked crate, direct or transitive, on a yanked version, on a licence outside the allow-list, or on a crate from outside crates.io; the daily run catches advisories published after the last change. GitHub mails a failed scheduled run to the user it attributes the schedule to (whoever last changed the `cron` line, or re-enabled the workflow), and in a public repository it disables the schedule after 60 days without activity, so look at the Actions tab now and then. When it goes red, run `cargo deny check` locally, read the advisory, and update the crate with `cargo update -p <crate> --precise <fixed version>` (a `Cargo.toml` bound only if one blocks the fix), then deploy as usual; for an unmaintained crate, move to its successor or to a newer version of the crate that pulls it in. Ignore an advisory in `deny.toml` only when no fix exists and the affected code is not used, with the reason and the date in a comment, and remove the ignore once a fix is out.
