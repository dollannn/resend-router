//! Constraint 4 for logs: run webhooks and checks with every log level on and look for the
//! address in the output. Its own test binary, because it installs the global subscriber.

mod common;

use common::{AppOptions, StubAnswer, event_body, spawn_app};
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
    let local = "secret.local.part";
    let addresses = [
        format!("{local}@customer.example"),
        format!("{local}@failing-dns.example"),
        format!("{local}@mailinator.com"),
    ];

    for address in &addresses {
        for (event_type, bounce) in [
            ("email.sent", None),
            ("email.delivered", None),
            ("email.bounced", Some("Permanent")),
            ("email.complained", None),
        ] {
            app.send_event(
                event_type,
                "Stable <noreply@stable.example>",
                address,
                bounce,
            )
            .await;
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

    let logs = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("intel check"), "logs were captured");
    assert!(logs.contains("client=\"test-product\"") || logs.contains("client=test-product"));
    assert!(!logs.contains(local), "an address leaked into the logs");

    app.cleanup().await;
}
