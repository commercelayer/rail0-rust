use std::sync::Arc;

use reqwest::Method;
use serde_json::{json, Value};

use crate::error::{LastRead, Result};
use crate::http::HttpClient;
use crate::paging::Pager;
use crate::path::path;
use crate::requests::{
    CreatePaymentRequest, DisputeFilters, Page, PaymentFilters, PrepareRequest, TransactionFilters,
    UpdatePaymentRequest,
};
use crate::types::{Dispute, Payment, PaymentDetail, Transaction, TransactionOperation};
use crate::waiting::{wait_until, WaitOptions};
use crate::TransactionOperation as Op;

/// The payment lifecycle.
///
/// Every on-chain operation takes two calls: a prepare returns the `unsigned_transaction`, you sign
/// it ([`sign_transaction`](crate::sign_transaction)) and submit it. The submit answers at once
/// (202): see `wait_until_settled`. The payee runs them, except a release (payer or payee) and a
/// dispute (payer).
///
/// `idempotency_key` on a prepare makes a repeat safe: without it, a prepare repeated after the
/// first transaction was sent opens a SECOND one. `id` is the payment's uuid or its `rail0_id`.
#[derive(Clone)]
pub struct PaymentsClient(pub(crate) Arc<HttpClient>);

/// The operation's part of a route.
fn segment(operation: &TransactionOperation) -> Result<String> {
    match operation {
        Op::CloseDispute => Ok("dispute/close".into()),
        other => path("{}", &[other.as_str()]),
    }
}

impl PaymentsClient {
    /// Creates a payment. The answer carries the `signing_payload` for the payer.
    ///
    /// The same `idempotency_key` returns the payment the first call created.
    pub async fn create(
        &self,
        params: &CreatePaymentRequest,
        idempotency_key: Option<&str>,
    ) -> Result<PaymentDetail> {
        let body = serde_json::to_value(params)?;
        self.0
            .call(Method::POST, "/payments", Some(body), idempotency_key)
            .await
    }

    /// The session wallet's payments, as payer or payee.
    pub async fn list(&self, filters: &PaymentFilters) -> Result<Page<Payment>> {
        self.0.list("/payments", filters).await
    }

    /// Every payment that matches, newest first, read by cursor a page at a time.
    ///
    /// The filters are the ones of `list`, without a `page`. `after` starts from a cursor.
    pub fn list_all(&self, filters: &PaymentFilters) -> Result<Pager<Payment>> {
        Pager::new(self.0.clone(), "/payments", filters, Some(""))
    }

    /// Reads the payment until none of its transactions is on its way, and returns it.
    ///
    /// Settled does not mean successful: read `status` and `last_error_code`. The first read is
    /// made at once. Network errors, 429 and 5xx are tolerated until the timeout. Then it fails
    /// with [`Rail0Error::WaitTimeout`](crate::Rail0Error::WaitTimeout), which carries the last
    /// payment read. To stop waiting earlier, drop the future.
    pub async fn wait_until_settled(
        &self,
        id: &str,
        options: &WaitOptions,
    ) -> Result<PaymentDetail> {
        let route = path("/payments/{}", &[id])?;
        wait_until(
            "payment",
            id,
            options,
            |limit| self.0.get_within(&route, limit),
            |payment: &PaymentDetail| !payment.in_flight,
            LastRead::Payment,
        )
        .await
    }

    /// The payment with its transactions.
    pub async fn get(&self, id: &str) -> Result<PaymentDetail> {
        self.0.get(&path("/payments/{}", &[id])?).await
    }

    /// Changes the description, the note or the reference. In any status: nothing on chain.
    pub async fn update(&self, id: &str, params: &UpdatePaymentRequest) -> Result<PaymentDetail> {
        self.0.patch(&path("/payments/{}", &[id])?, params).await
    }

    /// Stores the payer's signature: see [`sign_payment`](crate::sign_payment).
    pub async fn sign(&self, id: &str, signature: &str) -> Result<PaymentDetail> {
        let route = path("/payments/{}/sign", &[id])?;
        let body = json!({"signature": signature});
        self.0.call(Method::PUT, &route, Some(body), None).await
    }

    /// The payment's on-chain transactions.
    pub async fn transactions(
        &self,
        id: &str,
        filters: &TransactionFilters,
    ) -> Result<Page<Transaction>> {
        let route = path("/payments/{}/transactions", &[id])?;
        self.0.list(route, filters).await
    }

    pub async fn get_transaction(&self, id: &str, transaction_id: &str) -> Result<Transaction> {
        let route = path("/payments/{}/transactions/{}", &[id, transaction_id])?;
        self.0.get(&route).await
    }

    /// Sends again a signed transaction that never reached the chain.
    ///
    /// Only when it is `redrivable`. The same bytes are sent, so it cannot run twice.
    pub async fn redrive(&self, id: &str, transaction_id: &str) -> Result<Transaction> {
        let route = path(
            "/payments/{}/transactions/{}/redrive",
            &[id, transaction_id],
        )?;
        self.0.post(&route, &json!({})).await
    }

    /// The payment's dispute history.
    pub async fn disputes(&self, id: &str, filters: &DisputeFilters) -> Result<Page<Dispute>> {
        let route = path("/payments/{}/disputes", &[id])?;
        self.0.list(route, filters).await
    }

    // ── Generic prepare / submit ─────────────────────────────────────

    /// Builds an operation's unsigned transaction. The methods below are this, by name.
    pub async fn prepare(
        &self,
        id: &str,
        operation: impl Into<TransactionOperation>,
        params: &PrepareRequest,
        idempotency_key: Option<&str>,
    ) -> Result<Transaction> {
        let body = serde_json::to_value(params)?;
        // The operations that take nothing are sent no body at all.
        let body = body
            .as_object()
            .is_some_and(|b| !b.is_empty())
            .then_some(body);
        self.build(id, operation.into(), body, idempotency_key)
            .await
    }

    /// Hands over an operation's signed transaction, to be broadcast.
    pub async fn submit(
        &self,
        id: &str,
        operation: impl Into<TransactionOperation>,
        signed_transaction: &str,
    ) -> Result<Transaction> {
        let route = path("/payments/{}/", &[id])? + &segment(&operation.into())?;
        let body = json!({"signed_transaction": signed_transaction});
        self.0.post(&route, &body).await
    }

    /// Reports a transaction the wallet broadcast itself.
    pub async fn submit_by_hash(
        &self,
        id: &str,
        operation: impl Into<TransactionOperation>,
        transaction_hash: &str,
    ) -> Result<Transaction> {
        let route = path("/payments/{}/", &[id])? + &segment(&operation.into())? + "/submitted";
        let body = json!({"transaction_hash": transaction_hash});
        self.0.post(&route, &body).await
    }

    async fn build(
        &self,
        id: &str,
        operation: TransactionOperation,
        body: Option<Value>,
        idempotency_key: Option<&str>,
    ) -> Result<Transaction> {
        let route = path("/payments/{}/", &[id])? + &segment(&operation)? + "/prepare";
        // Phase 1 of a refund creates no transaction: its answer is the signing payload, without
        // an id. (A repeat with an idempotency key may answer with the transaction instead.)
        let signed = |body: &Value| !matches!(body["signature"].as_str(), None | Some(""));
        if operation == Op::Refund && !body.as_ref().is_some_and(signed) {
            return self.0.prepare_refund(&route, body, idempotency_key).await;
        }
        self.0
            .call(Method::POST, &route, body, idempotency_key)
            .await
    }

    // ── Payee ────────────────────────────────────────────────────────

    /// Holds the payer's funds in escrow.
    pub async fn authorize_prepare(
        &self,
        id: &str,
        idempotency_key: Option<&str>,
    ) -> Result<Transaction> {
        self.build(id, Op::Authorize, None, idempotency_key).await
    }

    pub async fn authorize(&self, id: &str, signed_transaction: &str) -> Result<Transaction> {
        self.submit(id, Op::Authorize, signed_transaction).await
    }

    /// Takes the payment in one step, without an escrow.
    pub async fn charge_prepare(
        &self,
        id: &str,
        idempotency_key: Option<&str>,
    ) -> Result<Transaction> {
        self.build(id, Op::Charge, None, idempotency_key).await
    }

    pub async fn charge(&self, id: &str, signed_transaction: &str) -> Result<Transaction> {
        self.submit(id, Op::Charge, signed_transaction).await
    }

    /// Takes escrowed funds, all or in part. `amount` is a human decimal, `"10.50"`.
    pub async fn capture_prepare(
        &self,
        id: &str,
        amount: &str,
        idempotency_key: Option<&str>,
    ) -> Result<Transaction> {
        let body = json!({"amount": amount});
        self.build(id, Op::Capture, Some(body), idempotency_key)
            .await
    }

    pub async fn capture(&self, id: &str, signed_transaction: &str) -> Result<Transaction> {
        self.submit(id, Op::Capture, signed_transaction).await
    }

    /// Returns the escrow to the payer. Only while nothing was captured.
    pub async fn void_prepare(
        &self,
        id: &str,
        idempotency_key: Option<&str>,
    ) -> Result<Transaction> {
        self.build(id, Op::Void, None, idempotency_key).await
    }

    pub async fn void(&self, id: &str, signed_transaction: &str) -> Result<Transaction> {
        self.submit(id, Op::Void, signed_transaction).await
    }

    /// Refunds, in two phases.
    ///
    /// 1. With only the `amount`, it returns a `signing_payload`: sign it with
    ///    [`sign_refund`](crate::sign_refund).
    /// 2. The same with the `signature` returns the transaction to sign and submit. Send `reason`
    ///    and `note` here.
    pub async fn refund_prepare(
        &self,
        id: &str,
        params: &PrepareRequest,
        idempotency_key: Option<&str>,
    ) -> Result<Transaction> {
        self.prepare(id, Op::Refund, params, idempotency_key).await
    }

    pub async fn refund(&self, id: &str, signed_transaction: &str) -> Result<Transaction> {
        self.submit(id, Op::Refund, signed_transaction).await
    }

    // ── Payer or payee ───────────────────────────────────────────────

    /// Returns an EXPIRED escrow to the payer.
    ///
    /// `from` is who will send it, the payer or the payee. By default, the caller.
    pub async fn release_prepare(
        &self,
        id: &str,
        from: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> Result<Transaction> {
        let body = from.map(|from| json!({"from": from}));
        self.build(id, Op::Release, body, idempotency_key).await
    }

    pub async fn release(&self, id: &str, signed_transaction: &str) -> Result<Transaction> {
        self.submit(id, Op::Release, signed_transaction).await
    }

    // ── Payer ────────────────────────────────────────────────────────

    /// Opens a dispute. It is a signal: it moves no money.
    ///
    /// `reason` is a code of [`DISPUTE_OPEN_REASONS`](crate::DISPUTE_OPEN_REASONS) or its bytes32.
    pub async fn dispute_prepare(
        &self,
        id: &str,
        reason: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> Result<Transaction> {
        let body = reason.map(|reason| json!({"reason": reason}));
        self.build(id, Op::Dispute, body, idempotency_key).await
    }

    pub async fn dispute(&self, id: &str, signed_transaction: &str) -> Result<Transaction> {
        self.submit(id, Op::Dispute, signed_transaction).await
    }

    /// Closes a dispute.
    ///
    /// `reason` is a code of [`DISPUTE_CLOSE_REASONS`](crate::DISPUTE_CLOSE_REASONS) or its
    /// bytes32.
    pub async fn close_dispute_prepare(
        &self,
        id: &str,
        reason: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> Result<Transaction> {
        let body = reason.map(|reason| json!({"reason": reason}));
        self.build(id, Op::CloseDispute, body, idempotency_key)
            .await
    }

    pub async fn close_dispute(&self, id: &str, signed_transaction: &str) -> Result<Transaction> {
        self.submit(id, Op::CloseDispute, signed_transaction).await
    }
}
