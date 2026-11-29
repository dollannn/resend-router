//! Round 6, S1: the real resolver adapter (`HickoryMailDns`) against a slow local name server.
//! The check waits at most 0.9 s and answers `domain_unknown`; the lookup's first round goes
//! on in the background, about 1.5 s at most, and caches the result for the next ask.

mod common;

use common::{AppOptions, TestApp, reasons, spawn_app};
use hickory_resolver::proto::{
    op::{Message, OpCode, ResponseCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, MX, TXT},
    },
};
use resend_router::intel::dns::{HickoryMailDns, MailDns};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::net::UdpSocket;

/// A name server that behaves like a recursive resolver doing slow work: the first query for
/// one of `slow_domain`'s own names starts a "resolution" that takes `delay`; every query for
/// that name is answered once it is done (a retry that arrives in time gets the answer). Other
/// names (the MX host) answer at once. The domain has the throwaway shape: its only MX is
/// `mail.<domain>`, no address record, SPF a single `ip4`.
async fn spawn_name_server(slow_domain: &'static str, delay: Duration) -> SocketAddr {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let address = socket.local_addr().unwrap();
    let ready_at: Arc<Mutex<HashMap<(String, RecordType), Instant>>> = Arc::default();
    tokio::spawn(async move {
        let mut buffer = vec![0_u8; 4096];
        loop {
            let Ok((length, from)) = socket.recv_from(&mut buffer).await else {
                return;
            };
            let Ok(request) = Message::from_vec(&buffer[..length]) else {
                continue;
            };
            let Some(query) = request.queries.first().cloned() else {
                continue;
            };
            let name = query.name().to_ascii().to_ascii_lowercase();
            let record_type = query.query_type();
            let slow = name == format!("{slow_domain}.");
            let ready = *ready_at
                .lock()
                .unwrap()
                .entry((name.clone(), record_type))
                .or_insert_with(|| Instant::now() + if slow { delay } else { Duration::ZERO });

            let socket = Arc::clone(&socket);
            tokio::spawn(async move {
                tokio::time::sleep_until(ready.into()).await;
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.metadata.recursion_desired = request.metadata.recursion_desired;
                response.metadata.recursion_available = true;
                response.metadata.response_code = ResponseCode::NoError;
                response.add_query(query.clone());
                let owner = query.name().clone();
                let host = Name::from_ascii(format!("mail.{slow_domain}.")).unwrap();
                let answer = match (slow, record_type) {
                    (true, RecordType::MX) => Some(RData::MX(MX::new(10, host.clone()))),
                    (true, RecordType::TXT) => Some(RData::TXT(TXT::new(vec![
                        "v=spf1 ip4:192.0.2.10 -all".to_string(),
                    ]))),
                    (false, RecordType::A) if *query.name() == host => {
                        Some(RData::A(A(Ipv4Addr::new(192, 0, 2, 10))))
                    }
                    _ => None,
                };
                if let Some(answer) = answer {
                    response.add_answer(Record::from_rdata(owner, 60, answer));
                }
                let _ = socket.send_to(&response.to_vec().unwrap(), from).await;
            });
        }
    });
    address
}

async fn app_with_name_server(address: SocketAddr) -> TestApp {
    let dns: Arc<dyn MailDns> = Arc::new(HickoryMailDns::with_name_server(address).unwrap());
    spawn_app(AppOptions {
        dns: Some(dns),
        ..AppOptions::default()
    })
    .await
}

async fn cache_rows(app: &TestApp, domain: &str) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM intel_domain_dns WHERE domain = $1")
        .bind(domain)
        .fetch_one(&app.db.pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_normal_name_server_is_judged_within_the_check() {
    let domain = "quick-ns.test";
    let app = app_with_name_server(spawn_name_server(domain, Duration::ZERO).await).await;

    let started = Instant::now();
    let body = app.check(&format!("someone@{domain}"), "signup").await;
    assert!(
        started.elapsed() < Duration::from_millis(900),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(body["verdict"], "risky", "{body}");
    assert_eq!(reasons(&body), ["domain_throwaway_pattern"]);
    // Cached just after the answer (the answer does not wait for the write).
    let waiting = Instant::now();
    while cache_rows(&app, domain).await == 0 {
        assert!(waiting.elapsed() < Duration::from_secs(2), "never cached");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    app.cleanup().await;
}

#[tokio::test]
async fn a_slow_name_server_is_unknown_now_and_cached_for_the_next_ask() {
    // 1.2 s: longer than the check waits (0.9 s), shorter than the first round may take.
    let domain = "slow-ns.test";
    let app =
        app_with_name_server(spawn_name_server(domain, Duration::from_millis(1_200)).await).await;

    let started = Instant::now();
    let first = app.check(&format!("first@{domain}"), "signup").await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(1_200),
        "answered in {elapsed:?}"
    );
    assert_eq!(first["verdict"], "allow", "{first}");
    assert_eq!(reasons(&first), ["domain_unknown"]);
    assert_eq!(cache_rows(&app, domain).await, 0, "not known yet");

    // The lookup's first round finishes in the background and caches the result.
    while cache_rows(&app, domain).await == 0 {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the background lookup never cached its result"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let started = Instant::now();
    let next = app.check(&format!("next@{domain}"), "signup").await;
    assert!(started.elapsed() < Duration::from_millis(300));
    assert_eq!(next["verdict"], "risky", "{next}");
    assert_eq!(reasons(&next), ["domain_throwaway_pattern"]);

    app.cleanup().await;
}
