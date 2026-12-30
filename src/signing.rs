//! Off-chain signing: the EIP-3009 authorizations, and the transactions the gateway prepares.
//!
//! Every signer that takes something the gateway built checks it first (`tx_verify`) and refuses
//! on a mismatch. There is no unchecked form.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::crypto::{hex_to_bytes, keccak256, parse_address, PrivateKey, Signature};
use crate::error::{Rail0Error, Result};
use crate::signer::{sign_with, signer_address, Signer};
use crate::tx_verify::{
    quantity, verify_payout_transaction, verify_signing_payload, verify_unsigned_transaction,
    PayoutChecks,
};
use crate::types::{PaymentDetail, Payout, Transaction, TransactionOperation};

/// EIP-712 domain of the token contract (not of RAIL0).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Eip712Domain {
    pub name: String,
    pub version: String,
    pub chain_id: u64,
    pub verifying_contract: String,
}

/// An EIP-3009 authorization of your own, for the raw signers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Eip3009Message {
    pub from: String,
    pub to: String,
    /// Base units, as a decimal string.
    pub value: String,
    pub valid_after: u64,
    pub valid_before: u64,
    /// 0x and 64 hex digits.
    pub nonce: String,
}

/// Checks the gateway's EIP-712 `signing_payload` and signs it, under its own primaryType.
///
/// [`sign_payment`] and [`sign_refund`] are this call with a clearer name. `payment` and `amount`
/// are what it is checked against: see [`verify_signing_payload`].
pub fn sign_signing_payload(
    key: &PrivateKey,
    payload: Option<&Value>,
    payment: &PaymentDetail,
    amount: Option<&str>,
) -> Result<Signature> {
    key.sign_digest(&payload_digest(payload, payment, amount, &key.address())?)
}

/// [`sign_signing_payload`] with a key held elsewhere: see [`Signer`].
pub async fn sign_signing_payload_with(
    signer: &impl Signer,
    payload: Option<&Value>,
    payment: &PaymentDetail,
    amount: Option<&str>,
) -> Result<Signature> {
    let digest = payload_digest(payload, payment, amount, &signer_address(signer)?)?;
    sign_with(signer, &digest).await
}

/// The digest to sign, once the payload is checked.
fn payload_digest(
    payload: Option<&Value>,
    payment: &PaymentDetail,
    amount: Option<&str>,
    signer: &str,
) -> Result<[u8; 32]> {
    verify_signing_payload(payload, payment, amount, Some(signer))?;
    payload
        .and_then(authorization_digest)
        .ok_or_else(|| Rail0Error::RefusedToSign("the signing payload is malformed".into()))
}

/// The payer's signature on a payment just created: pass its `to_hex()` to `payments.sign`.
///
/// Pass the `amount` you asked for: without it the payload is only held to the amount in the same
/// answer.
pub fn sign_payment(
    key: &PrivateKey,
    payment: &PaymentDetail,
    amount: Option<&str>,
) -> Result<Signature> {
    sign_signing_payload(key, payment.signing_payload.as_ref(), payment, amount)
}

/// [`sign_payment`] with a key held elsewhere: see [`Signer`].
pub async fn sign_payment_with(
    signer: &impl Signer,
    payment: &PaymentDetail,
    amount: Option<&str>,
) -> Result<Signature> {
    let payload = payment.signing_payload.as_ref();
    sign_signing_payload_with(signer, payload, payment, amount).await
}

/// The payee's signature on phase 1 of a refund, for phase 2: see
/// [`refund_prepare`](crate::PaymentsClient::refund_prepare).
pub fn sign_refund(
    key: &PrivateKey,
    transaction: &Transaction,
    payment: &PaymentDetail,
    amount: &str,
) -> Result<Signature> {
    let payload = transaction.signing_payload.as_ref();
    sign_signing_payload(key, payload, payment, Some(amount))
}

/// [`sign_refund`] with a key held elsewhere: see [`Signer`].
pub async fn sign_refund_with(
    signer: &impl Signer,
    transaction: &Transaction,
    payment: &PaymentDetail,
    amount: &str,
) -> Result<Signature> {
    let payload = transaction.signing_payload.as_ref();
    sign_signing_payload_with(signer, payload, payment, Some(amount)).await
}

/// Signs a raw EIP-3009 transferWithAuthorization you built yourself. Nothing is checked.
///
/// Not for a RAIL0 payment: use [`sign_payment`].
pub fn sign_transfer_with_authorization(
    key: &PrivateKey,
    domain: &Eip712Domain,
    message: &Eip3009Message,
) -> Result<Signature> {
    sign_raw(key, "TransferWithAuthorization", domain, message)
}

/// Same as [`sign_transfer_with_authorization`], for receiveWithAuthorization.
pub fn sign_receive_with_authorization(
    key: &PrivateKey,
    domain: &Eip712Domain,
    message: &Eip3009Message,
) -> Result<Signature> {
    sign_raw(key, "ReceiveWithAuthorization", domain, message)
}

fn sign_raw(
    key: &PrivateKey,
    primary_type: &str,
    domain: &Eip712Domain,
    message: &Eip3009Message,
) -> Result<Signature> {
    let payload = json!({"primaryType": primary_type, "domain": domain, "message": message});
    authorization_digest(&payload)
        .ok_or_else(|| Rail0Error::InvalidInput("malformed address, value or nonce".into()))
        .and_then(|digest| key.sign_digest(&digest))
}

/// The EIP-712 digest of an EIP-3009 authorization. None when a field cannot be encoded.
fn authorization_digest(payload: &Value) -> Option<[u8; 32]> {
    let (domain, message) = (&payload["domain"], &payload["message"]);
    let hash = |value: &Value| Some(keccak256(value.as_str()?.as_bytes()));
    let address = |value: &Value| {
        let mut word = [0; 32];
        word[12..].copy_from_slice(&parse_address(value.as_str()?)?);
        Some(word)
    };
    let uint = |value: &Value| quantity(value).map(|n| n.0);

    let separator = keccak256(
        &[
            keccak256(
                b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
            ),
            hash(&domain["name"])?,
            hash(&domain["version"])?,
            uint(&domain["chainId"])?,
            address(&domain["verifyingContract"])?,
        ]
        .concat(),
    );
    let typehash = keccak256(
        format!(
            "{}(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,\
             bytes32 nonce)",
            payload["primaryType"].as_str()?
        )
        .as_bytes(),
    );
    let message = keccak256(
        &[
            typehash,
            address(&message["from"])?,
            address(&message["to"])?,
            uint(&message["value"])?,
            uint(&message["validAfter"])?,
            uint(&message["validBefore"])?,
            hex_to_bytes(message["nonce"].as_str()?)?.try_into().ok()?,
        ]
        .concat(),
    );
    Some(keccak256(
        &[&b"\x19\x01"[..], &separator, &message].concat(),
    ))
}

/// Checks the transaction a prepare returned and signs it. Returns the raw 0x hex to submit.
///
/// ```no_run
/// # use rail0::*;
/// # async fn run(merchant: Rail0Client, key: PrivateKey, id: &str) -> Result<()> {
/// let payment = merchant.payments.get(id).await?;
/// let prepared = merchant.payments.capture_prepare(id, "50.00", None).await?;
/// let raw = sign_transaction(
///     &key,
///     &prepared,
///     &payment,
///     TransactionOperation::Capture,
///     Some("50.00"),
///     None,
/// )?;
/// merchant.payments.capture(id, &raw).await?;
/// # Ok(())
/// # }
/// ```
///
/// `amount` is required for a capture and a refund. `max_fee_wei` caps the network fee. See
/// [`verify_unsigned_transaction`].
pub fn sign_transaction(
    key: &PrivateKey,
    prepared: &Transaction,
    payment: &PaymentDetail,
    operation: impl Into<TransactionOperation>,
    amount: Option<&str>,
    max_fee_wei: Option<u128>,
) -> Result<String> {
    let unsigned = prepared.unsigned_transaction.as_deref();
    let signer = key.address();
    let tx = verify_unsigned_transaction(
        unsigned,
        payment,
        operation,
        amount,
        max_fee_wei,
        Some(&signer),
    )?;
    let (fields, digest) = eip1559_digest(&tx)?;
    Ok(raw_transaction(fields, &key.sign_digest(&digest)?))
}

/// [`sign_transaction`] with a key held elsewhere: see [`Signer`].
pub async fn sign_transaction_with(
    signer: &impl Signer,
    prepared: &Transaction,
    payment: &PaymentDetail,
    operation: impl Into<TransactionOperation>,
    amount: Option<&str>,
    max_fee_wei: Option<u128>,
) -> Result<String> {
    let unsigned = prepared.unsigned_transaction.as_deref();
    let address = signer_address(signer)?;
    let tx = verify_unsigned_transaction(
        unsigned,
        payment,
        operation,
        amount,
        max_fee_wei,
        Some(&address),
    )?;
    let (fields, digest) = eip1559_digest(&tx)?;
    Ok(raw_transaction(fields, &sign_with(signer, &digest).await?))
}

/// Checks a prepared payout's transfer and signs it. Returns the raw 0x hex to submit.
///
/// See [`verify_payout_transaction`]. `payouts.prepare_and_submit` does the whole sequence.
pub fn sign_payout_transaction(
    key: &PrivateKey,
    payout: &Payout,
    checks: &PayoutChecks<'_>,
) -> Result<String> {
    let tx = verify_payout_transaction(payout, checks, Some(&key.address()))?;
    let (fields, digest) = eip1559_digest(&tx)?;
    Ok(raw_transaction(fields, &key.sign_digest(&digest)?))
}

/// [`sign_payout_transaction`] with a key held elsewhere: see [`Signer`].
pub async fn sign_payout_transaction_with(
    signer: &impl Signer,
    payout: &Payout,
    checks: &PayoutChecks<'_>,
) -> Result<String> {
    let tx = verify_payout_transaction(payout, checks, Some(&signer_address(signer)?))?;
    let (fields, digest) = eip1559_digest(&tx)?;
    Ok(raw_transaction(fields, &sign_with(signer, &digest).await?))
}

/// The encoded fields of a type-2 transaction and the digest to sign. Its callers have verified
/// `tx`, recipient included.
fn eip1559_digest(tx: &Value) -> Result<(Vec<u8>, [u8; 32])> {
    let fields = eip1559_fields(tx)
        .ok_or_else(|| Rail0Error::RefusedToSign("the unsigned transaction is malformed".into()))?;
    let digest = keccak256(&[&[2], &rlp_list(&fields)[..]].concat());
    Ok((fields, digest))
}

fn raw_transaction(fields: Vec<u8>, signature: &Signature) -> String {
    let signed = [
        fields,
        rlp_uint(&[signature.v - 27]),
        rlp_uint(&signature.r),
        rlp_uint(&signature.s),
    ]
    .concat();
    format!("0x02{}", hex::encode(rlp_list(&signed)))
}

/// The nine fields, RLP-encoded one after the other. None when one cannot be read.
fn eip1559_fields(tx: &Value) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for name in [
        "chain_id",
        "nonce",
        "max_priority_fee_per_gas",
        "max_fee_per_gas",
        "gas_limit",
    ] {
        out.extend(rlp_uint(&quantity(&tx[name])?.0));
    }
    out.extend(rlp_bytes(&parse_address(tx["to"].as_str()?)?));
    out.extend(rlp_bytes(&[])); // value: verified to be zero
    out.extend(rlp_bytes(&hex_to_bytes(tx["data"].as_str()?)?));
    out.extend(rlp_list(&[])); // access list
    Some(out)
}

fn rlp_bytes(bytes: &[u8]) -> Vec<u8> {
    match bytes {
        [byte] if *byte < 0x80 => vec![*byte],
        _ => [&rlp_header(bytes.len(), 0x80)[..], bytes].concat(),
    }
}

/// A big-endian integer, without its leading zeros. 0 is empty.
fn rlp_uint(bytes: &[u8]) -> Vec<u8> {
    let zeros = bytes.iter().take_while(|b| **b == 0).count();
    rlp_bytes(&bytes[zeros..])
}

/// A list, from its items already encoded and joined.
fn rlp_list(items: &[u8]) -> Vec<u8> {
    [&rlp_header(items.len(), 0xc0)[..], items].concat()
}

fn rlp_header(length: usize, offset: u8) -> Vec<u8> {
    if length < 56 {
        return vec![offset + length as u8];
    }
    let size = length.to_be_bytes();
    let zeros = size.iter().take_while(|b| **b == 0).count();
    let size = &size[zeros..];
    [&[offset + 55 + size.len() as u8], size].concat()
}
