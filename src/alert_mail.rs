//! The router's own sending-health alert mail, told apart from every other mail.
//!
//! Its events come back through the webhook like any other mail's. An event counts as the
//! router's own only when all of these hold: alert email is configured, `data.tags` holds
//! [`ALERT_EMAIL_TAG`], `data.from` is the configured From address (the address part, ignoring
//! case), and every recipient is in `ALERT_EMAIL_TO` (at least one, and none in any `cc` or
//! `bcc` the event shows; the webhook body normally carries neither). The
//! tag alone proves nothing: any product can set it. Anything else is an ordinary event:
//! recorded, counted and routed.

use crate::config::AlertEmailConfig;
use serde_json::Value;

/// Resend tag (name, value) on the router's own alert mails.
pub const ALERT_EMAIL_TAG: (&str, &str) = ("resend_router", "sending_health_alert");

/// Whether `payload` (a Resend webhook body) is an event of the router's own alert mail.
pub fn is_own_alert_mail(alert_email: Option<&AlertEmailConfig>, payload: &Value) -> bool {
    let Some(config) = alert_email else {
        return false;
    };
    let Some(data) = payload.get("data") else {
        return false;
    };
    if !has_alert_tag(data) {
        return false;
    }
    let from_matches = data
        .get("from")
        .and_then(Value::as_str)
        .is_some_and(|from| address_part(from) == address_part(&config.from));
    if !from_matches {
        return false;
    }
    let listed = |raw: &str| {
        let address = address_part(raw);
        config.to.iter().any(|to| address_part(to) == address)
    };
    let recipients_listed = match data.get("to") {
        Some(Value::String(address)) => listed(address),
        Some(Value::Array(addresses)) => {
            !addresses.is_empty()
                && addresses
                    .iter()
                    .all(|address| address.as_str().is_some_and(listed))
        }
        _ => false,
    };
    // Any cc or bcc the event shows makes it someone else's mail (the alert mail has none).
    // The webhook body normally carries neither, so this rarely has anything to check.
    let no_copies = ["cc", "bcc"].iter().all(|field| match data.get(field) {
        None | Some(Value::Null) => true,
        Some(Value::Array(copies)) => copies.is_empty(),
        Some(Value::String(copy)) => copy.trim().is_empty(),
        Some(_) => false,
    });
    recipients_listed && no_copies
}

/// `data.tags` holds [`ALERT_EMAIL_TAG`], as an object (`{"name": "value"}`, the webhook's
/// shape) or as an array of `{"name", "value"}` (the send API's).
pub fn has_alert_tag(data: &Value) -> bool {
    let (name, value) = ALERT_EMAIL_TAG;
    match data.get("tags") {
        Some(Value::Object(tags)) => tags.get(name).and_then(Value::as_str) == Some(value),
        Some(Value::Array(tags)) => tags.iter().any(|tag| {
            tag.get("name").and_then(Value::as_str) == Some(name)
                && tag.get("value").and_then(Value::as_str) == Some(value)
        }),
        _ => false,
    }
}

/// The address of `Name <address>` or of a bare address, trimmed and lowercased.
fn address_part(raw: &str) -> String {
    let raw = raw.trim();
    let address = match (raw.rfind('<'), raw.ends_with('>')) {
        (Some(start), true) => &raw[start + 1..raw.len() - 1],
        _ => raw,
    };
    address.trim().to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::{has_alert_tag, is_own_alert_mail};
    use crate::config::AlertEmailConfig;
    use serde_json::{Value, json};

    fn config() -> AlertEmailConfig {
        AlertEmailConfig {
            to: vec!["ops@stable.se".to_string(), "Oncall@Stable.se".to_string()],
            from: "Stable Alerts <alerts@stable.se>".to_string(),
            api_key: "re_made_up_0123456789".to_string(),
            api_url: "http://127.0.0.1:9/emails".to_string(),
            test_marker: None,
        }
    }

    fn event(from: &str, to: Value, tags: Value) -> Value {
        json!({
            "type": "email.bounced",
            "data": { "from": from, "to": to, "tags": tags, "bounce": { "type": "Permanent" } }
        })
    }

    fn tag() -> Value {
        json!({ "resend_router": "sending_health_alert" })
    }

    #[test]
    fn only_the_configured_sender_to_the_configured_recipients_with_the_tag() {
        let config = config();
        let own = |payload: &Value| is_own_alert_mail(Some(&config), payload);

        assert!(own(&event(
            "Stable Alerts <alerts@stable.se>",
            json!(["ops@stable.se"]),
            tag()
        )));
        // The address part decides, ignoring case and the display name.
        assert!(own(&event(
            "ALERTS@stable.SE",
            json!(["OPS@stable.se", "oncall@stable.se"]),
            json!([{ "name": "resend_router", "value": "sending_health_alert" }])
        )));
        assert!(own(&event(
            "alerts@stable.se",
            json!("ops@stable.se"),
            tag()
        )));

        // The feature off: never.
        assert!(!is_own_alert_mail(
            None,
            &event("alerts@stable.se", json!(["ops@stable.se"]), tag())
        ));
        for (from, to, tags) in [
            // No tag, or another value.
            ("alerts@stable.se", json!(["ops@stable.se"]), json!({})),
            (
                "alerts@stable.se",
                json!(["ops@stable.se"]),
                json!({ "resend_router": "x" }),
            ),
            // Another sender, even on the same domain.
            ("news@stable.se", json!(["ops@stable.se"]), tag()),
            (
                "Stable Alerts <news@stable.se>",
                json!(["ops@stable.se"]),
                tag(),
            ),
            // A recipient outside the list, or none.
            ("alerts@stable.se", json!(["customer@example.com"]), tag()),
            (
                "alerts@stable.se",
                json!(["ops@stable.se", "customer@example.com"]),
                tag(),
            ),
            ("alerts@stable.se", json!([]), tag()),
            ("alerts@stable.se", json!([7]), tag()),
            ("alerts@stable.se", Value::Null, tag()),
        ] {
            assert!(
                !own(&event(from, to.clone(), tags.clone())),
                "{from} {to} {tags}"
            );
        }

        // A copy to anyone else makes it someone else's mail.
        let mut copied = event("alerts@stable.se", json!(["ops@stable.se"]), tag());
        copied["data"]["cc"] = json!(["ops@stable.se"]);
        assert!(!own(&copied));
        copied["data"]["cc"] = json!([]);
        assert!(own(&copied));
        copied["data"]["bcc"] = json!("someone@example.com");
        assert!(!own(&copied));
        assert!(!own(&json!({ "type": "email.sent" })));
    }

    #[test]
    fn recognises_the_tag_in_both_shapes() {
        for tags in [
            json!({ "resend_router": "sending_health_alert" }),
            json!({ "category": "x", "resend_router": "sending_health_alert" }),
            json!([{ "name": "resend_router", "value": "sending_health_alert" }]),
        ] {
            assert!(has_alert_tag(&json!({ "tags": tags })), "{tags}");
        }
        for tags in [
            json!({ "resend_router": "other" }),
            json!({ "resend_router": 1 }),
            json!([{ "name": "resend_router", "value": "other" }]),
            json!([{ "name": "category", "value": "sending_health_alert" }]),
            json!("resend_router"),
        ] {
            assert!(!has_alert_tag(&json!({ "tags": tags })), "{tags}");
        }
        assert!(!has_alert_tag(&json!({})));
    }
}
