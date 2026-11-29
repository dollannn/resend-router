//! Constraint 4 for logs: run webhooks and checks with every log level on and look for the
//! address in the output. Its own test binary, because it installs the global subscriber.

mod common;

use common::{AppOptions, StubAnswer, event_body, spawn_app, throwaway_records};
use std::{
    io::Write,
    sync::{Arc, Mutex},
};
use tracing_subscriber::fmt::MakeWriter;

#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl Write for Buffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Buffer {
    type Writer = Buffer;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test]
async fn logs_never_contain_the_address() {
    let buffer = Buffer::default();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(buffer.clone())
        .init();

    let app = spawn_app(AppOptions::default()).await;
    app.dns.set("failing-dns.example", StubAnswer::Fail);
    app.dns.set(
        "learned-in-logs.example",
        StubAnswer::Records(throwaway_records("learned-in-logs.example")),
    );
    let local = "secret.local.part";
    let addresses = [
        format!("{local}@customer.example"),
        format!("{local}@failing-dns.example"),
        format!("{local}@mailinator.com"),
    ];

    let mut posted = 0;
    for address in &addresses {
        for (event_type, bounce_type) in [
            ("email.sent", None),
            ("email.delivered", None),
            ("email.bounced", Some("Permanent")),
            ("email.bounced", Some("SomethingUndocumented")),
            ("email.complained", None),
            ("email.suppressed", None),
            ("email.opened", None),
        ] {
            // The address also in the subject, the bounce message and a display name.
            let mut data = serde_json::json!({
                "created_at": "2026-11-29T10:00:00.000Z",
                "email_id": format!("made-up-{posted}"),
                "from": "Stable <noreply@stable.example>",
                "to": [format!("Person {address} <{address}>")],
                "subject": format!("Welcome {address}"),
            });
            if let Some(bounce_type) = bounce_type {
                data["bounce"] = serde_json::json!({
                    "type": bounce_type,
                    "subType": "General",
                    "message": format!("550 5.1.1 <{address}>: Recipient address rejected"),
                    "diagnosticCode": [format!("smtp; 550 5.1.1 <{address}> unknown")]
                });
            }
            let body = serde_json::to_vec(&serde_json::json!({
                "type": event_type,
                "created_at": time::OffsetDateTime::now_utc()
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap(),
                "data": data,
            }))
            .unwrap();
            assert!(
                app.post_webhook(&format!("msg_logs_{posted}"), &body)
                    .await
                    .is_success()
            );
            posted += 1;
        }
        // Matched and routed, too.
        app.post_webhook(
            &format!("msg_routed_{}", address.len()),
            &event_body(
                "email.bounced",
                "Routed <hello@routed.example>",
                address,
                Some("Permanent"),
            ),
        )
        .await;
        for purpose in ["signup", "user_sent", "system"] {
            app.check(address, purpose).await;
        }
    }
    app.check(&format!("{local} broken@customer.example"), "signup")
        .await;
    app.check(&format!("{local}@secret part.example"), "signup")
        .await;

    // A learned state change, which is logged at warn.
    app.check("someone@learned-in-logs.example", "signup").await;
    for index in 0..3 {
        app.send_event(
            "email.bounced",
            "Stable <noreply@stable.example>",
            &format!("{local}.{index}@learned-in-logs.example"),
            Some("Permanent"),
        )
        .await;
    }

    // Facts were recorded (so the recording path ran with the logs on): per address, the six
    // events with a signal; the opens left none.
    assert_eq!(
        app.db
            .count("SELECT count(*) FROM intel_facts WHERE origin = 'webhook'")
            .await,
        3 * 6 + 3 + 3
    );

    let logs = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("intel check"), "logs were captured");
    assert!(logs.contains("learned domain state changed"));
    assert!(logs.contains("unknown bounce type"));
    assert!(logs.contains("client=\"test-product\"") || logs.contains("client=test-product"));
    assert!(!logs.contains(local), "an address leaked into the logs");

    app.cleanup().await;
}
