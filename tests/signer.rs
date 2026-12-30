//! Keys held elsewhere: the `_with` signers, the sessions and the payouts.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};

use common::{client, key, read, refused, vectors};
use k256::ecdsa::{Signature as Ecdsa, SigningKey};
use rail0::*;
use serde_json::{json, Value};

const OTHER: &str = "0x9999999999999999999999999999999999999999";

/// The order of the curve, to flip an s.
const ORDER: &str = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

type Answer = fn(Ecdsa) -> Result<Vec<u8>, SignerError>;

/// Holds the test key, and counts what it is asked.
struct Kms {
    address: String,
    answer: Answer,
    calls: AtomicUsize,
}

impl Kms {
    fn new(answer: Answer) -> Self {
        Self {
            address: vectors()["address"].as_str().unwrap().to_lowercase(),
            answer,
            calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

impl Signer for Kms {
    fn address(&self) -> String {
        self.address.clone()
    }

    async fn sign_digest(&self, digest: &[u8; 32]) -> Result<Vec<u8>, SignerError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        tokio::task::yield_now().await; // a real one waits for its service
        let bytes = hex::decode(&vectors()["private_key"].as_str().unwrap()[2..])?;
        let (signature, _) = SigningKey::from_slice(&bytes)?.sign_prehash_recoverable(digest)?;
        (self.answer)(signature)
    }
}

/// The other valid signature of the same digest: the one a KMS answers half of the times.
fn high_s(signature: Ecdsa) -> Ecdsa {
    let (r, s) = signature.split_bytes();
    let order = hex::decode(ORDER).unwrap();
    let (mut flipped, mut borrow) = ([0u8; 32], 0i16);
    for i in (0..32).rev() {
        let digit = i16::from(order[i]) - i16::from(s[i]) - borrow;
        borrow = i16::from(digit < 0);
        flipped[i] = digit.rem_euclid(256) as u8;
    }
    Ecdsa::from_scalars(r, flipped).unwrap()
}

fn payment() -> PaymentDetail {
    let mut payment = vectors()["payment"].clone();
    payment["id"] = json!("p1");
    payment["in_flight"] = json!(false);
    payment["signing_payload"] = vectors()["receive"]["payload"].clone();
    read(&payment)
}

fn prepared(operation: &str) -> Transaction {
    let unsigned = &vectors()["transactions"][operation]["unsigned"];
    Transaction {
        unsigned_transaction: Some(read(unsigned)),
        signing_payload: Some(vectors()["receive"]["payload"].clone()),
        ..Default::default()
    }
}

#[tokio::test]
async fn same_bytes_as_the_local_key() {
    let v = vectors();
    let answers: [Answer; 5] = [
        |s| Ok(s.to_der().as_bytes().to_vec()),
        |s| Ok(high_s(s).to_der().as_bytes().to_vec()),
        |s| Ok(s.to_vec()),
        |s| Ok(high_s(s).to_vec()),
        // The recovery byte is not trusted: it is worked out again.
        |s| Ok([&s.to_vec()[..], &[0x63]].concat()),
    ];
    for answer in answers {
        let (kms, payment) = (Kms::new(answer), payment());
        let signature = sign_payment_with(&kms, &payment, Some("1")).await.unwrap();
        assert_eq!(signature.to_hex(), v["receive"]["signature"]);
        let refund = sign_refund_with(&kms, &prepared("refund"), &payment, "1").await;
        assert_eq!(refund.unwrap(), signature);
        for (operation, v) in v["transactions"].as_object().unwrap() {
            let amount = matches!(operation.as_str(), "capture" | "refund").then_some("0.5");
            let tx = prepared(operation);
            let raw =
                sign_transaction_with(&kms, &tx, &payment, operation.as_str(), amount, None).await;
            assert_eq!(raw.unwrap(), v["raw"], "{operation}");
        }
        let payout: Payout = read(&v["payout"]["payout"]);
        let raw = sign_payout_transaction_with(&kms, &payout, &PayoutChecks::default()).await;
        assert_eq!(raw.unwrap(), v["payout"]["raw"]);
        assert_eq!(
            kms.calls(),
            3 + v["transactions"].as_object().unwrap().len()
        );
    }
}

#[tokio::test]
async fn what_is_refused_never_reaches_the_signer() {
    let mut kms = Kms::new(|s| Ok(s.to_vec()));
    let (void, payment) = (prepared("void"), payment());
    let capture = sign_transaction_with(&kms, &void, &payment, "capture", Some("1"), None).await;
    refused(capture, "you asked to capture");
    let signature = sign_payment_with(&kms, &payment, Some("2")).await;
    refused(signature, "you asked for 2000000");
    kms.address = OTHER.into();
    let raw = sign_transaction_with(&kms, &void, &payment, "void", None, None).await;
    refused(raw, "but the signing key is");
    kms.address = "0x12".into();
    let error = sign_payment_with(&kms, &payment, None).await.unwrap_err();
    assert!(matches!(error, Rail0Error::InvalidInput(_)), "{error}");
    assert_eq!(kms.calls(), 0);
}

#[tokio::test]
async fn an_answer_that_is_not_its_signature() {
    let cases: [(Answer, &str); 6] = [
        (|_| Ok(vec![]), "no usable signature"),
        (|_| Ok(vec![0; 64]), "no usable signature"),
        (|_| Ok(vec![1; 63]), "no usable signature"),
        // Another key's, or the one of a service that hashed the digest again.
        (
            |_| {
                let key = SigningKey::from_slice(&[1; 32])?;
                Ok(key.sign_prehash_recoverable(&[2; 32])?.0.to_vec())
            },
            "the signature is not one of 0x",
        ),
        // An r that is the x of no point.
        (
            |_| {
                let one = |n| [&[0; 31][..], &[n]].concat();
                Ok([one(5), one(1)].concat())
            },
            "the signature is not one of 0x",
        ),
        (|_| Err("kms:Sign denied".into()), "kms:Sign denied"),
    ];
    for (answer, message) in cases {
        let kms = Kms::new(answer);
        let error = sign_payment_with(&kms, &payment(), None).await.unwrap_err();
        assert!(matches!(error, Rail0Error::Signer(_)), "{error}");
        assert!(error.to_string().starts_with("signer: "), "{error}");
        assert!(error.to_string().contains(message), "{error}");
        assert_eq!(kms.calls(), 1);
    }
}

#[tokio::test]
async fn sessions() {
    let mut server = mockito::Server::new_async().await;
    let nonce = json!({"nonce": "abc12345", "expires_at": "2026-01-01T00:05:00Z"});
    let session = json!({"token": "jwt", "address": "0x", "account_id": null, "expires_at": "x"});
    let revoked = json!({"revoked_all": true, "cutoff_at": "x"});
    let mut routes = Vec::new();
    for (route, statement, body) in [
        ("/auth", LOGIN_STATEMENT, &session),
        ("/claim", CLAIM_STATEMENT, &session),
        ("/auth/revoke_all", REVOKE_ALL_STATEMENT, &revoked),
    ] {
        let proves = move |request: &mockito::Request| {
            let body: Value = serde_json::from_slice(request.body().unwrap()).unwrap();
            let message = body["message"].as_str().unwrap();
            let address = vectors()["address"].as_str().unwrap().to_owned();
            message.contains(statement)
                && message.lines().nth(1) == Some(address.as_str()) // checksummed
                && body["signature"] == personal_sign(&key(), message).unwrap()
        };
        let mock = server.mock("POST", route).match_request(proves);
        routes.push(mock.with_body(body.to_string()).create_async().await);
    }
    let nonces = server
        .mock("POST", "/auth/nonces")
        .with_body(nonce.to_string())
        .expect(4)
        .create_async()
        .await;

    let auth = client(&server.url()).auth;
    let (kms, host) = (Kms::new(|s| Ok(s.to_vec())), "api.rail0.xyz");
    auth.login(&kms, host, 1).await.unwrap();
    auth.claim_with_key(&kms, host, 1, "t", "1").await.unwrap();
    auth.revoke_all(&kms, host, 1).await.unwrap();
    let proof = auth.prove_address(&kms, host, 1).await.unwrap();
    assert!(proof.message.contains(WALLET_LINK_STATEMENT));
    nonces.assert_async().await;
    for route in routes {
        route.assert_async().await;
    }
}

#[tokio::test]
async fn payouts() {
    let mut server = mockito::Server::new_async().await;
    let payout = vectors()["payout"]["payout"].clone();
    server
        .mock("POST", "/payouts/prepare")
        .with_body(payout.to_string())
        .create_async()
        .await;
    let submit = server
        .mock("POST", "/payouts/po1/submit")
        .match_body(mockito::Matcher::Json(
            json!({"signed_transaction": vectors()["payout"]["raw"]}),
        ))
        .with_body(r#"{"id": "po1", "status": "submitted"}"#)
        .expect(2)
        .create_async()
        .await;
    let payouts = client(&server.url()).payouts;
    let (kms, checks) = (Kms::new(|s| Ok(s.to_vec())), PayoutChecks::default());
    let request = PreparePayoutRequest {
        destination_id: "d1".into(),
        amount: Some("all".into()),
        ..Default::default()
    };
    let sent = payouts.prepare_and_submit(&request, &kms, &checks).await;
    assert_eq!(sent.unwrap().status, PayoutStatus::Submitted);
    let payout: Payout = read(&payout);
    payouts
        .sign_and_submit(&payout, &kms, &checks)
        .await
        .unwrap();
    submit.assert_async().await;

    // Nothing is submitted when the signer fails, and the error says it.
    let kms = Kms::new(|_| Err("timeout".into()));
    let failed = payouts.sign_and_submit(&payout, &kms, &checks).await;
    assert!(matches!(failed, Err(Rail0Error::Signer(_))), "{failed:?}");
}

/// The futures can be spawned, as a server does.
#[test]
fn the_futures_are_send() {
    fn send<T: Send>(_: T) {}
    let (kms, payment) = (Kms::new(|s| Ok(s.to_vec())), payment());
    let c = client("http://localhost");
    send(c.auth.login(&kms, "localhost", 1));
    send(sign_payment_with(&kms, &payment, None));
}
