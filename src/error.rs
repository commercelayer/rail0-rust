use std::time::Duration;

use serde_json::Value;
use thiserror::Error;

use crate::hints::describe_error;
use crate::types::{PaymentDetail, Payout};

pub type Result<T, E = Rail0Error> = std::result::Result<T, E>;

/// Everything this SDK can fail with.
///
/// After a WRITE, only `Api`, `Json`, `InvalidInput`, `RefusedToSign` and `Signer` say that nothing was
/// done.
/// With any other the request may have been carried out: read the payment or the payout before sending
/// it again.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Rail0Error {
    /// A non-2xx answer from the gateway.
    #[error("{0}")]
    Api(Box<ApiError>),

    /// No answer, or one cut short: connection failure, timeout.
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    /// The gateway answered with a success and its body never arrived.
    #[error("the response body was lost after HTTP {status}")]
    LostBody { status: u16 },

    /// The gateway, or a proxy in front of it, answered a success the call cannot use.
    ///
    /// Not JSON, a list where an object belongs (or the reverse), or an object without its `id`,
    /// `token` or `nonce`. After a WRITE the operation may have been carried out all the same: read
    /// the resource back before repeating it. Never retried. The message leaves the body out,
    /// because it may hold a secret.
    #[error(
        "unexpected response to {method} {path} (HTTP {status}): {problem}{}",
        read_back(method)
    )]
    UnexpectedResponse {
        /// A 2xx.
        status: u16,
        method: String,
        /// The route, without its query string.
        path: String,
        problem: String,
    },

    /// `wait_until_settled` reached its deadline. The operation may still complete.
    #[error("{kind} {id} is not settled after {timeout:?}: the operation may still complete")]
    WaitTimeout {
        /// `"payment"` or `"payout"`.
        kind: &'static str,
        /// The id that was waited for.
        id: String,
        timeout: Duration,
        /// The last record read. `None` when every read failed.
        last: Option<Box<LastRead>>,
        /// The last read's failure, when the last one failed.
        source: Option<Box<Rail0Error>>,
    },

    /// A request that could not be written as JSON. It was not sent.
    #[error("invalid request: {0}")]
    Json(#[from] serde_json::Error),

    /// An argument the SDK cannot use. No request was sent.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// What the gateway prepared is not what was asked for. Nothing was signed.
    #[error("refusing to sign: {0}")]
    RefusedToSign(String),

    /// The [`Signer`](crate::Signer) failed, or its answer is not a signature of its address.
    /// Nothing was sent.
    #[error("signer: {0}")]
    Signer(#[source] crate::SignerError),

    /// The submit inside [`PayoutsClient::prepare_and_submit`](crate::PayoutsClient::prepare_and_submit)
    /// failed.
    ///
    /// The transfer was signed and handed to the gateway, so it may be on its way even though no
    /// answer came back. Any other error of that call means that nothing was signed.
    ///
    /// Look at `payout_id` before sending anything again: `payouts.get` says whether it is
    /// submitted, signed and waiting (`resend` it) or still unsigned (the submit never landed).
    /// Preparing another payout instead can pay twice.
    #[error("submit payout {payout_id}: {source}")]
    PayoutSubmit {
        payout_id: String,
        source: Box<Rail0Error>,
    },
}

/// What a [`Rail0Error::WaitTimeout`] had read last.
#[derive(Debug, Clone, PartialEq)]
pub enum LastRead {
    Payment(PaymentDetail),
    Payout(Payout),
}

fn read_back(method: &str) -> &'static str {
    match method {
        "GET" => "",
        _ => {
            ". The operation may have been carried out: read the resource back before repeating it"
        }
    }
}

impl Rail0Error {
    /// The gateway's answer, when there was one. Looks inside `PayoutSubmit` too.
    pub fn api(&self) -> Option<&ApiError> {
        match self {
            Self::Api(err) => Some(err),
            Self::PayoutSubmit { source, .. } => source.api(),
            _ => None,
        }
    }

    /// The gateway's error code, e.g. `"not_capturable"`: the field to branch on.
    pub fn code(&self) -> Option<&str> {
        self.api().map(|err| err.code.as_str())
    }
}

/// What the gateway said when it refused a request.
#[derive(Debug, Clone, PartialEq)]
pub struct ApiError {
    /// HTTP status.
    pub status: u16,
    /// The specific condition, e.g. `"not_capturable"`: the only field to branch on.
    /// `"unknown_error"` when the answer was not the gateway's (a proxy's HTML page).
    pub code: String,
    /// Short label, e.g. "Not enough balance".
    pub title: Option<String>,
    /// One or two sentences fit to show to a user.
    pub detail: Option<String>,
    /// How long to wait before retrying. Only on a 429 that names a window.
    pub retry_after: Option<Duration>,
    /// The whole parsed answer, `None` when it was not JSON. Some codes add fields to it, such as
    /// `payout_id` with `payout_in_progress`. Nothing is removed from it, in `Debug` either.
    pub body: Option<Value>,
}

impl ApiError {
    /// This SDK's next step for the code. It adds to `detail`.
    pub fn hint(&self) -> Option<&'static str> {
        describe_error(&self.code)
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (HTTP {})", self.code, self.status)?;
        match &self.detail {
            Some(detail) => write!(f, ": {detail}"),
            None => Ok(()),
        }
    }
}

pub(crate) fn invalid<T>(message: impl Into<String>) -> Result<T> {
    Err(Rail0Error::InvalidInput(message.into()))
}
