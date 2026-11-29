//! What a Resend webhook says about deliverability.
//!
//! Fields relied on (Resend webhook docs, https://resend.com/docs/webhooks/emails/bounced and
//! the sibling pages, read 2026-11-29): top-level `type` and `created_at`; `data.email_id`,
//! `data.from` (may carry a display name), `data.to` (array of recipient addresses) and, on
//! `email.bounced`, `data.bounce.type` / `data.bounce.subType`. Bounce types are `Permanent`
//! (hard), `Transient` (soft) and `Undetermined`
//! (https://resend.com/docs/dashboard/emails/email-bounces); the webhook page also names
//! `Temporary`.

use crate::{
    error::{AppError, AppResult},
    resend::extract_email_domain,
};
use serde_json::Value;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

#[derive(Clone, PartialEq, Eq)]
pub struct IntelEvent {
    pub event_type: Option<String>,
    pub event_at: Option<OffsetDateTime>,
    pub email_id: Option<String>,
    pub sender_domain: Option<String>,
    /// Raw `data.to` entries. Never logged.
    pub recipients: Vec<String>,
    pub bounce_type: Option<String>,
    pub bounce_subtype: Option<String>,
}

/// Leaves out the recipients.
impl std::fmt::Debug for IntelEvent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IntelEvent")
            .field("event_type", &self.event_type)
            .field("event_at", &self.event_at)
            .field("email_id", &self.email_id)
            .field("sender_domain", &self.sender_domain)
            .field("recipients", &self.recipients.len())
            .field("bounce_type", &self.bounce_type)
            .field("bounce_subtype", &self.bounce_subtype)
            .finish()
    }
}

/// The deliverability meaning of one event for one recipient.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    Sent,
    Delivered,
    HardBounce,
    SoftBounce,
    Complaint,
    /// `email.suppressed`: the address is on the account's suppression list.
    Suppressed,
    /// Another outbound event (opened, clicked, delayed, failed, scheduled): it marks the
    /// address as seen but changes no counter.
    Seen,
}

impl Signal {
    pub fn as_str(self) -> &'static str {
        match self {
            Signal::Sent => "sent",
            Signal::Delivered => "delivered",
            Signal::HardBounce => "hard_bounce",
            Signal::SoftBounce => "soft_bounce",
            Signal::Complaint => "complaint",
            Signal::Suppressed => "suppressed",
            Signal::Seen => "seen",
        }
    }
}

impl IntelEvent {
    /// `None` for events that say nothing about mail we sent: inbound mail
    /// (`email.received`) and non-email events (domains, contacts, ...).
    pub fn signal(&self) -> Option<Signal> {
        let event_type = self.event_type.as_deref()?;
        if !event_type.starts_with("email.") || event_type == "email.received" {
            return None;
        }

        Some(match event_type {
            "email.sent" => Signal::Sent,
            "email.delivered" => Signal::Delivered,
            "email.complained" => Signal::Complaint,
            "email.suppressed" => Signal::Suppressed,
            "email.bounced" => match classify_bounce(self.bounce_type.as_deref()) {
                BounceClass::Hard => Signal::HardBounce,
                BounceClass::Soft => Signal::SoftBounce,
            },
            _ => Signal::Seen,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BounceClass {
    Hard,
    Soft,
}

/// `Permanent` is a hard bounce; `Transient`, `Temporary` and `Undetermined` are soft. Resend
/// documents `email.bounced` as "permanently rejected", so a missing or unrecognised type is
/// treated as hard.
pub fn classify_bounce(bounce_type: Option<&str>) -> BounceClass {
    match bounce_type.map(str::trim) {
        Some(value)
            if value.eq_ignore_ascii_case("transient")
                || value.eq_ignore_ascii_case("temporary")
                || value.eq_ignore_ascii_case("undetermined") =>
        {
            BounceClass::Soft
        }
        _ => BounceClass::Hard,
    }
}

pub fn parse_event(body: &[u8]) -> AppResult<IntelEvent> {
    let value = serde_json::from_slice::<Value>(body)
        .map_err(|_| AppError::bad_request("webhook payload is not valid json"))?;
    let data = value.get("data").unwrap_or(&Value::Null);
    let bounce = data.get("bounce").unwrap_or(&Value::Null);

    let recipients = match data.get("to") {
        Some(Value::String(address)) => vec![address.clone()],
        Some(Value::Array(addresses)) => addresses
            .iter()
            .filter_map(Value::as_str)
            .map(ToString::to_string)
            .collect(),
        _ => Vec::new(),
    };

    Ok(IntelEvent {
        event_type: string_field(&value, "type"),
        event_at: value
            .get("created_at")
            .and_then(Value::as_str)
            .and_then(|raw| OffsetDateTime::parse(raw, &Rfc3339).ok()),
        email_id: string_field(data, "email_id"),
        sender_domain: data
            .get("from")
            .and_then(Value::as_str)
            .and_then(extract_email_domain),
        recipients,
        bounce_type: string_field(bounce, "type"),
        bounce_subtype: string_field(bounce, "subType").or_else(|| string_field(bounce, "subtype")),
    })
}

fn string_field(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(ToString::to_string)
}

#[cfg(test)]
mod tests {
    use super::{BounceClass, Signal, classify_bounce, parse_event};

    // The example payload from https://resend.com/docs/webhooks/emails/bounced (2026-11-29).
    const DOCS_BOUNCE: &[u8] = br#"{
      "type": "email.bounced",
      "created_at": "2026-11-22T23:41:12.126Z",
      "data": {
        "broadcast_id": "8b146471-e88e-4322-86af-016cd36fd216",
        "created_at": "2026-11-22T23:41:11.894Z",
        "email_id": "56761188-7520-42d8-8898-ff6fc54ce618",
        "message_id": "<111-222-333@email.example.com>",
        "from": "Acme <onboarding@resend.dev>",
        "to": ["delivered@resend.dev"],
        "subject": "Sending this example",
        "template_id": "43f68331-0622-4e15-8202-246a0388854b",
        "bounce": {
          "message": "The recipient's email address is on the suppression list because it has a recent history of producing hard bounces.",
          "subType": "Suppressed",
          "type": "Permanent"
        },
        "tags": {
          "category": "confirm_email"
        }
      }
    }"#;

    #[test]
    fn parses_the_documented_bounce_payload() {
        let event = parse_event(DOCS_BOUNCE).unwrap();

        assert_eq!(event.event_type.as_deref(), Some("email.bounced"));
        assert_eq!(
            event.email_id.as_deref(),
            Some("56761188-7520-42d8-8898-ff6fc54ce618")
        );
        assert_eq!(event.sender_domain.as_deref(), Some("resend.dev"));
        assert_eq!(event.recipients, vec!["delivered@resend.dev".to_string()]);
        assert_eq!(event.bounce_type.as_deref(), Some("Permanent"));
        assert_eq!(event.bounce_subtype.as_deref(), Some("Suppressed"));
        assert_eq!(event.event_at.unwrap().unix_timestamp(), 1_795_390_872);
        assert_eq!(event.signal(), Some(Signal::HardBounce));
    }

    #[test]
    fn classifies_bounce_types() {
        assert_eq!(classify_bounce(Some("Permanent")), BounceClass::Hard);
        assert_eq!(classify_bounce(Some("Transient")), BounceClass::Soft);
        assert_eq!(classify_bounce(Some("Temporary")), BounceClass::Soft);
        assert_eq!(classify_bounce(Some("Undetermined")), BounceClass::Soft);
        assert_eq!(classify_bounce(None), BounceClass::Hard);
    }

    #[test]
    fn inbound_and_non_email_events_carry_no_signal() {
        let received = parse_event(
            br#"{"type":"email.received","data":{"from":"someone@example.com","to":["inbox@stable.se"]}}"#,
        )
        .unwrap();
        let contact =
            parse_event(br#"{"type":"contact.created","data":{"email":"someone@example.com"}}"#)
                .unwrap();
        let delayed = parse_event(
            br#"{"type":"email.delivery_delayed","data":{"from":"a@stable.se","to":["b@example.com"]}}"#,
        )
        .unwrap();

        assert_eq!(received.signal(), None);
        assert_eq!(contact.signal(), None);
        assert!(contact.recipients.is_empty());
        assert_eq!(delayed.signal(), Some(Signal::Seen));

        let suppressed = parse_event(
            br#"{"type":"email.suppressed","data":{"from":"a@stable.se","to":["b@example.com"],"suppressed":{"type":"OnAccountSuppressionList"}}}"#,
        )
        .unwrap();
        assert_eq!(suppressed.signal(), Some(Signal::Suppressed));
    }

    #[test]
    fn debug_output_leaves_out_recipients() {
        let event = parse_event(DOCS_BOUNCE).unwrap();
        assert!(!format!("{event:?}").contains("delivered@resend.dev"));
    }

    #[test]
    fn rejects_invalid_json_without_echoing_it() {
        let error = parse_event(b"someone@example.com").unwrap_err().to_string();
        assert!(!error.contains("someone"));
    }
}
