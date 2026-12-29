//! Waiting for a record to settle, and reading a whole collection.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::client;
use rail0::*;

const BUSY: &str = r#"{"id": "p", "in_flight": true, "decimals": 6, "status": "authorized"}"#;
const DONE: &str = r#"{"id": "p", "in_flight": false, "decimals": 6, "status": "captured"}"#;

/// One mock per answer, each served once, in order. The last one is served from then on.
async fn answers(route: &str, list: &[(usize, &str, &str)]) -> mockito::ServerGuard {
    let mut server = mockito::Server::new_async().await;
    let count = Arc::new(AtomicUsize::new(0));
    for (i, (status, retry_after, body)) in list.iter().enumerate() {
        let (count, served, last) = (count.clone(), count.clone(), i + 1 == list.len());
        let mut mock = server
            .mock("GET", route)
            .match_request(move |_| {
                // Mocks are tried in order: only the one whose turn it is matches.
                let turn = count.load(Ordering::SeqCst);
                turn == i || (last && turn > i)
            })
            .with_status(*status);
        if !retry_after.is_empty() {
            mock = mock.with_header("Retry-After", retry_after);
        }
        let body = body.to_string();
        mock.with_body_from_request(move |_| {
            served.fetch_add(1, Ordering::SeqCst);
            body.clone().into()
        })
        .create_async()
        .await;
    }
    server
}

fn quick(timeout: u64) -> WaitOptions {
    WaitOptions {
        timeout: Duration::from_millis(timeout),
        interval: Duration::from_millis(5),
    }
}

#[tokio::test]
async fn a_payment_settles() {
    let server = answers(
        "/payments/p",
        &[
            (200, "", BUSY),
            (503, "", "<h1>"),
            (429, "0.1", r#"{"code": "rate_limited"}"#),
            (200, "", ""), // the body is lost
            (200, "", DONE),
        ],
    )
    .await;
    let start = Instant::now();
    let payments = client(&server.url()).payments;
    // Spawned: the future must be Send.
    let wait = tokio::spawn(async move { payments.wait_until_settled("p", &quick(10_000)).await });
    assert_eq!(wait.await.unwrap().unwrap().status, PaymentStatus::Captured);
    assert!(start.elapsed() >= Duration::from_millis(100)); // the Retry-After
}

#[tokio::test]
async fn a_settled_payment_is_read_at_once() {
    let server = answers("/payments/p", &[(200, "", DONE)]).await;
    let options = WaitOptions {
        timeout: Duration::ZERO,
        ..Default::default()
    };
    let payments = client(&server.url()).payments;
    payments.wait_until_settled("p", &options).await.unwrap();
    assert_eq!(WaitOptions::default().timeout, Duration::from_secs(300));
    assert_eq!(WaitOptions::default().interval, Duration::from_secs(3));
}

#[tokio::test]
async fn a_payout_settles() {
    for status in ["confirmed", "failed"] {
        let row = |status| format!(r#"{{"id": "o", "status": "{status}"}}"#);
        let (pending, submitted, last) = (row("pending"), row("submitted"), row(status));
        let list = [
            (200, "", &*pending),
            (200, "", &*submitted),
            (200, "", &*last),
        ];
        let server = answers("/payouts/o", &list).await;
        let payouts = client(&server.url()).payouts;
        let payout = payouts.wait_until_settled("o", &quick(10_000)).await;
        assert_eq!(payout.unwrap().status.as_str(), status);
    }
}

#[tokio::test]
async fn the_deadline() {
    let server = answers("/payments/p", &[(200, "", BUSY)]).await;
    let payments = client(&server.url()).payments;
    let start = Instant::now();
    let options = WaitOptions {
        timeout: Duration::from_millis(100),
        interval: Duration::from_secs(60), // never slept in full
    };
    let error = payments
        .wait_until_settled("p", &options)
        .await
        .unwrap_err();
    assert!(start.elapsed() < Duration::from_secs(5));
    assert!(error.to_string().contains("may still complete"), "{error}");
    let Rail0Error::WaitTimeout {
        id, last, source, ..
    } = error
    else {
        panic!("{error}");
    };
    assert_eq!(id, "p");
    assert!(source.is_none());
    assert!(matches!(last.as_deref(), Some(LastRead::Payment(p)) if p.in_flight));
}

#[tokio::test]
async fn the_deadline_without_an_answer() {
    // Nothing is read before a Retry-After that ends past the deadline.
    let server = answers("/payouts/o", &[(429, "60", "{}"), (200, "", "[]")]).await;
    let payouts = client(&server.url()).payouts;
    let error = payouts.wait_until_settled("o", &quick(50)).await;
    match error.unwrap_err() {
        Rail0Error::WaitTimeout { last, source, .. } => {
            assert!(last.is_none());
            assert_eq!(source.unwrap().api().unwrap().status, 429);
        }
        other => panic!("{other}"),
    }
}

#[tokio::test]
async fn other_errors_end_the_wait() {
    let server = answers("/payments/p", &[(404, "", r#"{"code": "not_found"}"#)]).await;
    let payments = client(&server.url()).payments;
    let error = payments.wait_until_settled("p", &quick(10_000)).await;
    assert_eq!(error.unwrap_err().code(), Some("not_found"));

    // Absent is not "settled".
    let body = r#"{"id": "p", "decimals": 6, "status": "captured"}"#;
    let server = answers("/payments/p", &[(200, "", body)]).await;
    let payments = client(&server.url()).payments;
    let error = payments.wait_until_settled("p", &quick(10_000)).await;
    let error = error.unwrap_err().to_string();
    assert!(error.contains("the body has no in_flight"), "{error}");

    let zero = WaitOptions {
        interval: Duration::ZERO,
        ..Default::default()
    };
    let error = payments.wait_until_settled("p", &zero).await.unwrap_err();
    assert!(matches!(error, Rail0Error::InvalidInput(_)));
}

// ── Whole collections ────────────────────────────────────────────────

type Seen = Arc<Mutex<Vec<String>>>;

/// Pages by path and query. Like the gateway, each names the next cursor in a header.
async fn pages(list: &[(&str, &[&str], &str)]) -> (mockito::ServerGuard, Seen) {
    let mut server = mockito::Server::new_async().await;
    let seen = Seen::default();
    for (path, ids, next) in list {
        let log = seen.clone();
        let rows: Vec<_> = ids
            .iter()
            .map(|id| {
                serde_json::json!({
                    "id": id, "in_flight": false, "decimals": 6, "emitted_at": "x",
                    "topic": "payments.created",
                })
            })
            .collect();
        let body = serde_json::Value::from(rows).to_string();
        let mock = server.mock("GET", *path).with_header("x-next-cursor", next);
        mock.with_body_from_request(move |request| {
            let path = request.path_and_query().to_owned();
            log.lock().unwrap().push(path);
            body.clone().into()
        })
        .create_async()
        .await;
    }
    (server, seen)
}

#[tokio::test]
async fn list_all_payments() {
    let (server, seen) = pages(&[
        (
            "/payments?after=&per_page=2&status=authorized",
            &["a", "b"],
            "c1",
        ),
        ("/payments?after=c1&per_page=2&status=authorized", &[], "c2"),
        (
            "/payments?after=c2&per_page=2&status=authorized",
            &["c"],
            "",
        ),
    ])
    .await;
    let filters = PaymentFilters {
        status: vec![PaymentStatus::Authorized],
        per_page: Some(2),
        ..Default::default()
    };
    let mut rows = client(&server.url()).payments.list_all(&filters).unwrap();
    assert!(seen.lock().unwrap().is_empty());
    let mut ids = vec![rows.next().await.unwrap().unwrap().id];
    assert_eq!(seen.lock().unwrap().len(), 1); // a page at a time
    while let Some(row) = rows.next().await.unwrap() {
        ids.push(row.id);
    }
    assert_eq!(ids, ["a", "b", "c"]);
    assert!(rows.next().await.unwrap().is_none());
    assert_eq!(seen.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn list_all_payouts_and_events() {
    let (server, _) = pages(&[
        ("/payouts?after=", &["a"], ""),
        ("/events", &["b"], "b"), // blank is not an event id: no `after`
        ("/events?after=b", &["c"], ""),
    ])
    .await;
    let c = client(&server.url());
    let mut payouts = c.payouts.list_all(&Default::default()).unwrap();
    assert_eq!(payouts.next().await.unwrap().unwrap().id, "a");
    let mut events = c.events.list_all(&Default::default()).unwrap();
    assert_eq!(events.next().await.unwrap().unwrap().id, "b");
    assert_eq!(events.next().await.unwrap().unwrap().id, "c");
    assert!(events.next().await.unwrap().is_none());
    let from = EventFilters {
        after: Some("b".into()),
        ..Default::default()
    };
    let mut events = c.events.list_all(&from).unwrap();
    assert_eq!(events.next().await.unwrap().unwrap().id, "c");
}

#[tokio::test]
async fn a_repeated_cursor_ends_the_walk_with_an_error() {
    let (server, _) = pages(&[
        ("/payments?after=", &["a"], "c1"),
        ("/payments?after=c1", &["b"], "c1"),
    ])
    .await;
    let payments = client(&server.url()).payments;
    let mut rows = payments.list_all(&Default::default()).unwrap();
    assert_eq!(rows.next().await.unwrap().unwrap().id, "a");
    assert_eq!(rows.next().await.unwrap().unwrap().id, "b");
    let error = rows.next().await.unwrap_err().to_string();
    assert!(error.contains("same cursor"), "{error}");
    assert!(rows.next().await.unwrap().is_none());
}

#[test]
fn list_all_takes_no_page() {
    let c = client("http://127.0.0.1:1");
    let payments = c.payments.list_all(&PaymentFilters {
        page: Some(2),
        ..Default::default()
    });
    let payouts = c.payouts.list_all(&PayoutFilters {
        page: Some(2),
        ..Default::default()
    });
    assert!(matches!(payments, Err(Rail0Error::InvalidInput(_))));
    assert!(matches!(payouts, Err(Rail0Error::InvalidInput(_))));
}
