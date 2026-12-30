mod common;

use std::time::{Duration, UNIX_EPOCH};

use common::vectors;
use rail0::*;

#[test]
fn to_base_units_is_exact() {
    for (human, decimals, want) in [
        ("1.50", 6, "1500000"),
        (" 0.000001 ", 6, "1"),
        ("0", 6, "0"),
        ("0.0", 6, "0"),
        ("12", 0, "12"),
        ("007", 0, "7"),
        ("10.50000000", 6, "10500000"),
        ("1.000", 0, "1"),
    ] {
        assert_eq!(to_base_units(human, decimals).unwrap(), want, "{human}");
    }
    for bad in [
        "",
        "-1",
        "1.",
        ".5",
        "1e3",
        "1,5",
        "٣",
        "10.5000001",
        "1.2.3",
    ] {
        assert!(to_base_units(bad, 6).is_err(), "{bad}");
    }
}

#[test]
fn format_amount_drops_trailing_zeros() {
    for (base, decimals, want) in [
        ("1500000", 6, "1.5"),
        ("1", 6, "0.000001"),
        ("2000000", 6, "2"),
        ("0", 6, "0"),
        ("15", 0, "15"),
        ("n/a", 6, "n/a"),
    ] {
        assert_eq!(format_amount(base, decimals), want);
    }
}

#[test]
fn webhook_signature() {
    let v = vectors();
    let text = |name: &str| v["webhook"][name].as_str().unwrap().to_owned();
    let (body, signature, timestamp, secret) = (
        text("body"),
        text("signature"),
        text("timestamp"),
        text("secret"),
    );
    let sent: u64 = timestamp.parse().unwrap();
    let upper = signature.to_uppercase();
    let check = |body: &str, signature, timestamp, secret: &str, now| {
        verify_webhook_signature_at(
            body.as_bytes(),
            signature,
            None,
            timestamp,
            secret,
            WEBHOOK_TOLERANCE,
            UNIX_EPOCH + Duration::from_secs(now),
        )
    };
    let (sig, time) = (Some(signature.as_str()), Some(timestamp.as_str()));

    assert_eq!(
        expected_webhook_signature(body.as_bytes(), &timestamp, &secret),
        signature
    );
    assert!(check(&body, sig, time, &secret, sent));
    assert!(check(&body, Some(&upper), time, &secret, sent));
    assert!(check(&body, sig, time, &secret, sent + 300));
    assert!(check(&body, sig, time, &secret, sent - 300));

    assert!(!check(&body, sig, time, &secret, sent + 301));
    assert!(!check(&body, sig, time, &secret, sent - 301));
    assert!(!check(&format!("{body} "), sig, time, &secret, sent));
    assert!(!check(&body, sig, time, "", sent));
    assert!(!check(&body, sig, time, "other", sent));
    for bad in [None, Some(""), Some("è"), Some(&signature[..10])] {
        assert!(!check(&body, bad, time, &secret, sent), "{bad:?}");
    }
    for bad in [None, Some("soon"), Some("-1")] {
        assert!(!check(&body, sig, bad, &secret, sent), "{bad:?}");
    }
    assert!(
        !verify_webhook_signature(body.as_bytes(), sig, None, time, &secret),
        "years old"
    );
}

#[test]
fn webhook_signature_during_a_rotation() {
    let v = vectors();
    let text = |name: &str| v["webhook"][name].as_str().unwrap().to_owned();
    let (body, timestamp, new) = (text("body"), text("timestamp"), text("secret"));
    let signature = text("signature");
    let previous = expected_webhook_signature(body.as_bytes(), &timestamp, "old");
    let sent: u64 = timestamp.parse().unwrap();
    let check = |secret: &str, previous, now| {
        verify_webhook_signature_at(
            body.as_bytes(),
            Some(&signature),
            previous,
            Some(&timestamp),
            secret,
            WEBHOOK_TOLERANCE,
            UNIX_EPOCH + Duration::from_secs(now),
        )
    };

    assert!(check(&new, Some(&previous), sent));
    assert!(check("old", Some(&previous), sent));
    assert!(!check("other", Some(&previous), sent));
    assert!(!check("old", None, sent));
    assert!(!check("old", Some("è"), sent));
    assert!(!check("old", Some(&previous), sent + 301));
}

#[test]
fn dispute_reasons() {
    use DisputeSide::{Close, Open};
    let first = &DISPUTE_OPEN_REASONS[0];
    assert_eq!(lookup_dispute_reason(first.code, Open), Some(first));
    let upper = first.bytes32.to_uppercase();
    assert_eq!(lookup_dispute_reason(&upper, Open), Some(first));
    assert_eq!(lookup_dispute_reason(first.code, Close), None);
    assert_ne!(
        lookup_dispute_reason("other", Open),
        lookup_dispute_reason("other", Close)
    );
    assert!(lookup_dispute_reason("full_refund", Close).is_some());
    assert!(DISPUTE_CLOSE_REASONS
        .iter()
        .all(|r| r.code != "full_refund"));
    for none in ["", &format!("0x{}", "0".repeat(64))] {
        assert_eq!(lookup_dispute_reason(none, Open), None);
    }
}

#[test]
fn stablecoins() {
    assert!(chain_info("nope").is_none() && eip3009_tokens("nope").is_empty());
    assert_eq!(chain_info("arc-testnet").unwrap().chain_id, 5_042_002);
    assert!(eip3009_tokens("arc-testnet")
        .iter()
        .any(|t| t.symbol == "USDC"));
    assert_eq!(chain_info("arc").unwrap().chain_id, 5042);
    let arc: Vec<_> = eip3009_tokens("arc")
        .iter()
        .map(|t| (t.symbol, t.address, t.decimals))
        .collect();
    assert_eq!(
        arc,
        [
            ("USDC", "0x3600000000000000000000000000000000000000", 6),
            ("EURC", "0xbEf5f6d51CB62b58e6A8f77868681825C6fe21c1", 6),
        ]
    );
    let celo = eip3009_tokens("celo");
    assert!(celo
        .iter()
        .any(|t| t.address == "0xcebA9300f2b948710d2653dD7B07f33A8B32118C"));
    assert!(STABLECOINS
        .iter()
        .flat_map(|c| c.tokens)
        .all(|t| is_address(t.address)));
}

#[test]
fn hints() {
    assert!(describe_error("not_payee").is_some());
    assert!(describe_error("nope").is_none());
    for code in [
        "account_required",
        "default_payment_method",
        "fee_changed",
        "foreign_transaction_hash",
        "invalid_payment_windows",
        "invalid_token",
        "missing_authorization",
        "payout_fee_above_prepared",
        "payout_in_progress",
        "token_expired",
        "token_revoked",
        // The onboarding codes of auth.signup and auth.claim.
        "account_email_taken",
        "account_name_taken",
        "account_wallet_taken",
        "email_domain_not_allowed",
        "email_provider_not_configured",
        "onboarding_link_expired",
        "onboarding_link_invalid",
        "onboarding_link_superseded",
        "onboarding_unavailable",
        "terms_required",
    ] {
        assert!(describe_error(code).is_some(), "{code}");
    }
}

#[test]
fn values_a_later_gateway_adds_are_kept() {
    let text = r#"{"id": "p", "in_flight": true, "status": "frozen", "chain_id": 1, "amount": null, "new_field": 1}"#;
    let payment: Payment = serde_json::from_str(text).unwrap();
    assert_eq!(payment.status, PaymentStatus::Unrecognized("frozen".into()));
    assert_eq!(
        (payment.status.as_str(), payment.amount.as_str()),
        ("frozen", "")
    );
    assert_eq!(serde_json::to_value(&payment).unwrap()["status"], "frozen");
}

#[test]
fn a_key_field_that_is_missing_is_not_defaulted() {
    let payment = r#"{"id": "p", "status": "captured"}"#;
    let error = serde_json::from_str::<PaymentDetail>(payment).unwrap_err();
    assert!(error.to_string().contains("in_flight"), "{error}");
    assert!(serde_json::from_str::<Payment>(r#"{"in_flight": false}"#).is_err());
    assert!(serde_json::from_str::<Session>(r#"{"token": null}"#).is_err());
    assert!(serde_json::from_str::<Nonce>("{}").is_err());
}

#[test]
fn debug_shows_no_secret() {
    let secret = || "S3CRET".to_owned();
    let shown = [
        format!(
            "{:?}",
            Session {
                token: secret(),
                ..Default::default()
            }
        ),
        format!(
            "{:?}",
            WebhookWithSecret {
                shared_secret: secret(),
                ..Default::default()
            }
        ),
        format!(
            "{:?}",
            SiweProof {
                message: secret(),
                signature: secret(),
            }
        ),
        format!(
            "{:?}",
            ClaimRequest {
                token: secret(),
                message: secret(),
                signature: secret(),
                ..Default::default()
            }
        ),
        format!(
            "{:?}",
            CreateWalletRequest {
                message: secret(),
                signature: secret(),
                ..Default::default()
            }
        ),
        format!(
            "{:?}",
            PrepareRequest {
                signature: Some(secret()),
                ..Default::default()
            }
        ),
    ];
    for text in shown {
        assert!(!text.contains("S3CRET"), "{text}");
        assert!(text.contains("[redacted]"), "{text}");
    }
}

#[test]
fn chains_are_resolved_by_slug_or_id() {
    let chains: Vec<Blockchain> = [
        (1, "arc", "mainnet"),
        (2, "arc", "testnet"),
        (3, "base", "mainnet"),
    ]
    .map(|(chain_id, slug, network_type)| Blockchain {
        chain_id,
        slug: slug.into(),
        network_type: network_type.into(),
        ..Default::default()
    })
    .into();
    assert_eq!(resolve_chain(&chains, "BASE").unwrap().chain_id, 3);
    assert_eq!(resolve_chain(&chains, " 2 ").unwrap().chain_id, 2);
    for (reference, message) in [
        ("arc", "ambiguous"),
        ("nope", "Available slugs: arc, base"),
        ("9", "no chain matches chain id"),
        ("", "empty"),
    ] {
        let error = resolve_chain(&chains, reference).unwrap_err().to_string();
        assert!(error.contains(message), "{error}");
    }
}
