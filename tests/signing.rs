mod common;

use common::{key, read, refused, vectors};
use rail0::*;
use serde_json::{json, Value};

const OTHER: &str = "0x9999999999999999999999999999999999999999";

fn payment() -> PaymentDetail {
    payment_with("in_flight", json!(false))
}

fn payment_with(field: &str, value: Value) -> PaymentDetail {
    let mut payment = vectors()["payment"].clone();
    payment["id"] = json!("p1");
    payment["in_flight"] = json!(false);
    payment[field] = value;
    read(&payment)
}

fn unsigned(operation: &str) -> String {
    let text = &vectors()["transactions"][operation]["unsigned"];
    text.as_str().unwrap().to_owned()
}

fn prepared(unsigned: String) -> Transaction {
    Transaction {
        unsigned_transaction: Some(unsigned),
        ..Default::default()
    }
}

fn amount_for(operation: &str) -> Option<&'static str> {
    matches!(operation, "capture" | "refund").then_some("0.5")
}

/// JSON text with some fields replaced.
fn patched(text: &str, changes: &Value) -> String {
    let mut tx: Value = serde_json::from_str(text).unwrap();
    for (name, value) in changes.as_object().unwrap() {
        tx[name] = value.clone();
    }
    tx.to_string()
}

// ── Same bytes as the TypeScript SDK ─────────────────────────────────

#[test]
fn keys() {
    let v = vectors();
    assert_eq!(key().address(), v["address"]);
    let bare = &v["private_key"].as_str().unwrap()[2..];
    assert_eq!(bare.parse::<PrivateKey>().unwrap().address(), v["address"]);
    let digits = "ab".repeat(32);
    for bad in [
        "0x1".into(),
        "zz".repeat(32),
        "0".repeat(64),
        "".into(),
        "ab".repeat(31),
        "ab".repeat(33),
        format!(" {digits}"),
        format!("{digits}\n"),
        format!("0X{digits}"),
        format!("0x0x{digits}"),
    ] {
        let message = bad.parse::<PrivateKey>().unwrap_err().to_string();
        assert!(bad.is_empty() || !message.contains(&bad), "{message}");
        assert!(!message.contains("abab"), "{message}");
    }
    let shown = format!("{:?}", key());
    assert!(!shown.contains(&bare[..8]), "{shown}");
}

#[test]
fn authorization_signatures() {
    for kind in ["receive", "transfer"] {
        let v = &vectors()[kind];
        let payload = &v["payload"];
        let checked = sign_signing_payload(&key(), Some(payload), &payment(), None).unwrap();
        assert_eq!(checked.to_hex(), v["signature"]);

        let created = PaymentDetail {
            signing_payload: Some(payload.clone()),
            ..payment()
        };
        let signed = sign_payment(&key(), &created, Some("1")).unwrap();
        assert_eq!(signed, checked);

        let phase1 = Transaction {
            signing_payload: Some(payload.clone()),
            ..Default::default()
        };
        let signed = sign_refund(&key(), &phase1, &payment(), "1.00").unwrap();
        assert_eq!(signed, checked);

        let m = &payload["message"];
        let message = Eip3009Message {
            from: read(&m["from"]),
            to: read(&m["to"]),
            value: read(&m["value"]),
            valid_after: 0,
            valid_before: 2_000_000_000,
            nonce: read(&m["nonce"]),
        };
        let raw = match kind {
            "receive" => sign_receive_with_authorization,
            _ => sign_transfer_with_authorization,
        };
        let domain: Eip712Domain = read(&payload["domain"]);
        assert_eq!(raw(&key(), &domain, &message).unwrap(), checked);
        let bad = Eip3009Message {
            nonce: "0x12".into(),
            ..message
        };
        assert!(raw(&key(), &domain, &bad).is_err());
    }
}

#[test]
fn transaction_signatures() {
    let v = vectors();
    let operations = v["transactions"].as_object().unwrap();
    assert_eq!(operations.len(), RAIL0_FUNCTION_SIGNATURES.len());
    for (operation, v) in operations {
        let raw = sign_transaction(
            &key(),
            &prepared(unsigned(operation)),
            &payment(),
            operation.as_str(),
            amount_for(operation),
            None,
        );
        assert_eq!(raw.unwrap(), v["raw"], "{operation}");
    }
}

#[test]
fn payout_signature() {
    let v = &vectors()["payout"];
    let payout: Payout = read(&v["payout"]);
    let destination = PayoutDestination {
        id: payout.destination_id.clone(),
        chain_id: payout.chain_id,
        token: payout.token.clone(),
        address: payout.address.clone(),
        ..Default::default()
    };
    let checks = PayoutChecks {
        destination: Some(&destination),
        amount: Some("11.00"),
        decimals: Some(6),
        max_amount: Some("11000000"),
        max_fee_wei: None,
    };
    let raw = sign_payout_transaction(&key(), &payout, &checks);
    assert_eq!(raw.unwrap(), v["raw"]);
}

// ── What is refused ──────────────────────────────────────────────────

#[test]
fn refused_transactions() {
    let call = |selector: &str, zeros| format!("0x{selector}{}", "0".repeat(zeros));
    for (changes, message) in [
        (json!({"value": 1}), "attaches native currency"),
        (json!({"value": "0x1"}), "attaches native currency"),
        (json!({"value": false}), "attaches native currency"),
        (json!({"chain_id": 1}), "targets chain 1"),
        (
            json!({"chain_id": null}),
            "but this payment is on chain 84532",
        ),
        (json!({"from": OTHER}), "but the signing key is"),
        (json!({"to": null}), "deploys a contract"),
        (json!({"to": ""}), "deploys a contract"),
        (json!({"to": "0x12"}), "is not an address"),
        (json!({"to": OTHER}), "this payment's RAIL0 contract is"),
        (
            json!({"data": null}),
            "too short to carry a function selector",
        ),
        (json!({"data": "0xè9438554"}), "the calldata is not hex"),
        (
            json!({"data": call("095ea7b3", 128)}),
            "the call is selector 0x095ea7b3",
        ),
        (
            json!({"data": call("69438554", 10)}),
            "too short to carry a paymentId",
        ),
        (json!({"gas_limit": "many"}), "malformed"),
        (json!({"value": []}), "attaches native currency"),
    ] {
        let tx = prepared(patched(&unsigned("void"), &changes));
        let raw = sign_transaction(
            &key(),
            &tx,
            &payment(),
            TransactionOperation::Void,
            None,
            None,
        );
        refused(raw, message);
    }
}

#[test]
fn refused_amount_word() {
    let tx: Value = serde_json::from_str(&unsigned("capture")).unwrap();
    let data = tx["data"].as_str().unwrap();
    let cut = json!({"data": data[..data.len() - 10]});
    let short = patched(&unsigned("capture"), &cut);
    let check = |tx: &str, amount| {
        verify_unsigned_transaction(Some(tx), &payment(), "capture", amount, None, None)
    };
    refused(
        check(&short, Some("0.5")),
        "too short to carry the capture amount",
    );
    refused(
        check(&unsigned("capture"), Some(&"9".repeat(80))),
        "is too large",
    );
}

/// The gateway's JSON may carry a quantity as a number, a decimal or a hex string.
#[test]
fn integers_in_every_spelling() {
    let void = &vectors()["transactions"]["void"];
    let tx: Value = serde_json::from_str(&unsigned("void")).unwrap();
    let chain = tx["chain_id"].as_u64().unwrap();
    for chain in [
        json!(chain),
        json!(chain.to_string()),
        json!(format!("0x{chain:x}")),
    ] {
        for value in [
            json!(0),
            json!("0"),
            json!("0x0"),
            json!(""),
            json!(null),
            json!(0.0),
        ] {
            let same = patched(
                &unsigned("void"),
                &json!({"chain_id": chain, "value": value}),
            );
            let raw = sign_transaction(&key(), &prepared(same), &payment(), "void", None, None);
            assert_eq!(raw.unwrap(), void["raw"]);
        }
    }
    // Two separators in a row are one.
    let close = verify_unsigned_transaction(
        Some(&unsigned("close_dispute")),
        &payment(),
        "close - Dispute",
        None,
        None,
        None,
    );
    assert!(close.is_ok(), "{close:?}");
}

#[test]
fn refused_operations_and_amounts() {
    let check = |prepared: &str, operation: &str, amount, payment: &PaymentDetail| {
        verify_unsigned_transaction(
            Some(&unsigned(prepared)),
            payment,
            operation,
            amount,
            None,
            None,
        )
    };
    let p = &payment();
    refused(
        check("capture", "void", None, p),
        "the call is capture() but you asked to void",
    );
    refused(
        check("capture", "capture", None, p),
        "without the amount you asked for",
    );
    refused(
        check("capture", "capture", Some("0.4"), p),
        "capture 500000 base units but you asked for 400000",
    );
    refused(
        check("capture", "capture", Some("0.5000001"), p),
        "7 decimal places",
    );
    refused(check("void", "approve", None, p), "no known RAIL0 function");

    for (field, value, message) in [
        (
            "rail0_contract",
            json!(null),
            "without the payment's rail0_contract",
        ),
        ("chain_id", json!(null), "without the payment's chain_id"),
        ("decimals", json!(null), "decimals are unknown"),
        (
            "rail0_id",
            json!(format!("0x{}", "ee".repeat(32))),
            "acts on payment",
        ),
        ("rail0_id", json!("0xabc"), "without the payment's rail0_id"),
        (
            "rail0_id",
            json!(format!("0x{}", "zz".repeat(32))),
            "without the payment's rail0_id",
        ),
    ] {
        refused(
            check("refund", "refund", Some("0.5"), &payment_with(field, value)),
            message,
        );
    }
    for (bad, message) in [
        (Some("{"), "not valid JSON"),
        (Some("[]"), "not an object"),
        (None, "no unsigned transaction"),
    ] {
        refused(
            verify_unsigned_transaction(bad, p, "void", None, None, None),
            message,
        );
    }
}

#[test]
fn refused_payloads() {
    let payload = &vectors()["receive"]["payload"];
    for (pointer, value, message) in [
        ("/primaryType", json!("Permit"), "is not an EIP-3009"),
        (
            "/types/EIP712Domain/0/type",
            json!("bytes"),
            "not exactly the token's domain",
        ),
        (
            "/types/ReceiveWithAuthorization/0/name",
            json!("to"),
            "not exactly the EIP-3009 struct",
        ),
        ("/message/from", json!(OTHER), "but the signing key is"),
        ("/message/to", json!(OTHER), "this payment's RAIL0 contract"),
        (
            "/message/value",
            json!("1000001"),
            "for 1000001 base units but you asked for 1000000",
        ),
        (
            "/message/value",
            json!(null),
            "base units but you asked for",
        ),
        ("/message/nonce", json!("0x12"), "malformed"),
        ("/domain/chainId", json!(1), "scoped to chain 1"),
        ("/domain/verifyingContract", json!(OTHER), "against token"),
        ("/domain", json!(null), "no domain or message"),
        ("/types", json!(null), "has no types"),
    ] {
        let mut payload = payload.clone();
        *payload.pointer_mut(pointer).unwrap() = value;
        refused(
            sign_signing_payload(&key(), Some(&payload), &payment(), None),
            message,
        );
    }
    let mut extra = payload.clone();
    extra["types"]["Extra"] = json!([]);
    refused(
        verify_signing_payload(Some(&extra), &payment(), None, None),
        "which an EIP-3009 authorization does not use",
    );

    refused(
        verify_signing_payload(None, &payment(), None, None),
        "no signing payload",
    );
    refused(
        verify_signing_payload(Some(payload), &payment(), Some("0.5"), None),
        "you asked for 500000",
    );
    for field in ["chain_id", "token", "rail0_contract", "amount"] {
        let payment = payment_with(field, json!(null));
        refused(
            verify_signing_payload(Some(payload), &payment, None, None),
            "cannot check",
        );
    }
}

#[test]
fn refused_payouts() {
    let source = &vectors()["payout"]["payout"];
    let good: Payout = read(source);
    let data = |fill: &str, length| json!({"data": format!("0xa9059cbb{}", fill.repeat(length))});
    for (changes, message) in [
        (json!({"value": 1}), "attaches native currency"),
        (json!({"chain_id": 1}), "targets chain 1"),
        (json!({"to": OTHER}), "this payout's token is"),
        (
            json!({"data": format!("0x095ea7b3{}", "0".repeat(128))}),
            "not transfer(address,uint256)",
        ),
        (json!({"data": "0xa9059c"}), "carries no function call"),
        (data("0", 64), "too short for a transfer"),
        (data("0", 130), "after the transfer's arguments"),
        (data("f", 128), "left-padded"),
        (data("0", 128), "but the payout's destination is"),
    ] {
        let payout = Payout {
            unsigned_transaction: Some(patched(
                good.unsigned_transaction.as_ref().unwrap(),
                &changes,
            )),
            ..good.clone()
        };
        refused(
            sign_payout_transaction(&key(), &payout, &PayoutChecks::default()),
            message,
        );
    }

    for (amount, decimals, max_amount, message) in [
        (Some("10"), None, None, "decimals are unknown"),
        (Some("10"), Some(6), None, "you asked for 10000000"),
        (
            None,
            None,
            Some("10999999"),
            "more than the 10999999 allowed",
        ),
        (None, None, Some("11.0"), "is not base units"),
    ] {
        let checks = PayoutChecks {
            amount,
            decimals,
            max_amount,
            ..Default::default()
        };
        refused(sign_payout_transaction(&key(), &good, &checks), message);
    }

    for (field, value, message) in [
        ("address", json!(OTHER), "address is 0x9999"),
        ("id", json!("d2"), "not d2"),
        ("chain_id", json!(null), "destination is on chain 0"),
        ("token", json!(OTHER), "the destination takes"),
    ] {
        let mut destination = source.clone();
        destination["id"] = source["destination_id"].clone();
        destination["status"] = json!("verified");
        destination[field] = value;
        let checks = PayoutChecks {
            destination: Some(&read(&destination)),
            ..Default::default()
        };
        refused(sign_payout_transaction(&key(), &good, &checks), message);
    }
    for (field, value, message) in [
        ("chain_id", json!(0), "without the payout's chain_id"),
        ("token", json!("USDC"), "token \"USDC\" is not an address"),
        (
            "address",
            json!(""),
            "destination address \"\" is not an address",
        ),
        ("amount", json!("11.0"), "amount \"11.0\" is not base units"),
        ("amount", json!("1"), "base units but the payout is for 1"),
    ] {
        let mut payout = source.clone();
        payout[field] = value;
        let payout: Payout = read(&payout);
        refused(
            verify_payout_transaction(&payout, &PayoutChecks::default(), None),
            message,
        );
    }
    let signed = Payout {
        unsigned_transaction: None,
        ..good
    };
    refused(
        verify_payout_transaction(&signed, &PayoutChecks::default(), None),
        "no unsigned transaction",
    );
}

// ── The cap on the network fee ───────────────────────────────────────

/// Gas limit × maximum fee per gas.
fn fee_of(unsigned: &str) -> u128 {
    let tx: Value = serde_json::from_str(unsigned).unwrap();
    let number = |name: &str| -> u128 {
        let text = tx[name].to_string();
        text.trim_matches('"').parse().unwrap()
    };
    number("gas_limit") * number("max_fee_per_gas")
}

#[test]
fn the_network_fee_is_capped() {
    let void = unsigned("void");
    let sign = |text: String, limit| {
        let void = TransactionOperation::Void;
        sign_transaction(&key(), &prepared(text), &payment(), void, None, Some(limit))
    };
    let fee = fee_of(&void);
    assert_eq!(
        sign(void.clone(), fee).unwrap(),
        vectors()["transactions"]["void"]["raw"]
    );
    let limit = fee - 1;
    refused(
        sign(void.clone(), limit),
        &format!("the network fee could reach {fee} wei, above your limit of {limit}"),
    );
    refused(sign(void.clone(), 0), "above your limit of 0");
    for field in ["gas_limit", "max_fee_per_gas"] {
        for value in [json!(null), json!(""), json!("x"), json!(-1), json!(1.5)] {
            let mut changes = json!({});
            changes[field] = value;
            refused(
                sign(patched(&void, &changes), u128::MAX),
                "cannot check the network fee",
            );
        }
    }
    // Beyond 128 bits, and beyond 256: exact, and never wrapped into a small one.
    let max = format!("0x{}", "f".repeat(64));
    for (gas, price, fee) in [
        (
            json!("0x10000000000000000"),
            json!("0x10000000000000000"),
            "340282366920938463463374607431768211456",
        ),
        (
            json!(max),
            json!(2),
            "231584178474632390847141970017375815706539969331281128078915168015826259279870",
        ),
    ] {
        let changes = json!({"gas_limit": gas, "max_fee_per_gas": price});
        refused(
            sign(patched(&void, &changes), u128::MAX),
            &format!("could reach {fee} wei"),
        );
    }
}

#[test]
fn the_network_fee_of_a_payout_is_capped() {
    let payout: Payout = read(&vectors()["payout"]["payout"]);
    let fee = fee_of(payout.unsigned_transaction.as_ref().unwrap());
    let checks = |limit| PayoutChecks {
        max_fee_wei: Some(limit),
        ..Default::default()
    };
    assert!(sign_payout_transaction(&key(), &payout, &checks(fee)).is_ok());
    refused(
        sign_payout_transaction(&key(), &payout, &checks(fee - 1)),
        "above your limit of",
    );
}
