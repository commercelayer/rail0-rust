use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::crypto::personal_digest;
use crate::error::Result;
use crate::http::HttpClient;
use crate::signer::{sign_with, signer_address, Signer};
use crate::string_enum::redacted_debug;
use crate::types::{Nonce, Session};

// One statement per purpose, and the gateway binds each to its own endpoint: a login proof, which
// is handed out at every sign-in, cannot be replayed to register a wallet or to end the sessions.
pub const LOGIN_STATEMENT: &str = "Sign in to RAIL0";
pub const WALLET_LINK_STATEMENT: &str = "Add this wallet to your RAIL0 account";
pub const REVOKE_ALL_STATEMENT: &str = "Sign out of RAIL0 everywhere";
pub const CLAIM_STATEMENT: &str = "Claim this RAIL0 merchant account with this wallet";

/// A signed EIP-4361 message.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct SiweProof {
    pub message: String,
    pub signature: String,
}

redacted_debug! { SiweProof {} secret { message, signature } }

/// Body of `auth.signup`.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct SignupRequest {
    /// The account's name, at most 100 characters. Unique among accounts.
    pub name: String,
    /// Where the link is sent.
    pub email: String,
    /// The merchant's wallet: the claim must be signed by it.
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignupResult {
    /// Always `check_your_email`, also when the email already has an account.
    pub status: String,
}

/// Body of `auth.claim`.
#[derive(Clone, Default, PartialEq, Serialize)]
pub struct ClaimRequest {
    /// What follows `#` in the emailed link.
    pub token: String,
    /// The signed EIP-4361 message, with [`CLAIM_STATEMENT`].
    pub message: String,
    pub signature: String,
    /// The version of the terms the merchant accepted.
    pub terms_version: String,
}

redacted_debug! { ClaimRequest { terms_version } secret { token, message, signature } }

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogoutResult {
    pub revoked: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RevokeAllResult {
    pub revoked_all: bool,
    pub cutoff_at: String,
}

/// The fields of an EIP-4361 message.
#[derive(Debug, Clone, Copy)]
pub struct SiweMessage<'a> {
    /// Host only, without port or scheme.
    pub domain: &'a str,
    /// EIP-55 checksummed: strict verifiers refuse a lowercase one.
    pub address: &'a str,
    /// Its host must be `domain`.
    pub uri: &'a str,
    /// 1, or a chain the gateway has active.
    pub chain_id: u64,
    /// From `auth.get_nonce`.
    pub nonce: &'a str,
    /// One line shown to the user, or `""`.
    pub statement: &'a str,
    /// ISO-8601. `None` is now.
    pub issued_at: Option<&'a str>,
}

/// Builds the EIP-4361 text exactly as the gateway parses it.
pub fn build_siwe_message(message: &SiweMessage<'_>) -> String {
    let SiweMessage {
        domain,
        address,
        uri,
        chain_id,
        nonce,
        ..
    } = message;
    // Without a statement, two blank lines precede `URI:`.
    let statement = match message.statement {
        "" => String::new(),
        text => format!("{text}\n"),
    };
    let issued_at = message
        .issued_at
        .map_or_else(|| iso8601(SystemTime::now()), str::to_owned);
    format!(
        "{domain} wants you to sign in with your Ethereum account:\n\
         {address}\n\n\
         {statement}\n\
         URI: {uri}\n\
         Version: 1\n\
         Chain ID: {chain_id}\n\
         Nonce: {nonce}\n\
         Issued At: {issued_at}"
    )
}

/// A time as `2026-12-23T14:04:05Z`.
fn iso8601(time: SystemTime) -> String {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // Civil date from a day count, with years that start in March so that the leap day is last.
    let days = secs / 86_400 + 719_468;
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    let year = era * 400 + year_of_era + u64::from(month <= 2);
    let (hour, minute, second) = (secs / 3_600 % 24, secs / 60 % 60, secs % 60);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Sign-In with Ethereum (EIP-4361).
#[derive(Clone)]
pub struct AuthClient(pub(crate) Arc<HttpClient>);

impl AuthClient {
    /// A single-use nonce.
    pub async fn get_nonce(&self) -> Result<Nonce> {
        self.0.post("/auth/nonces", &json!({})).await
    }

    /// Exchanges a signed message for a session.
    ///
    /// The token is also installed on this client, so every later call is authenticated. A server
    /// that relays a user's sign-in then carries that user's session: use a client per sign-in
    /// there. A failed verify leaves the current token untouched.
    ///
    /// `account_id` is `None` when the wallet belongs to no account (a buyer).
    pub async fn verify(&self, message: &str, signature: &str) -> Result<Session> {
        let body = json!({"message": message, "signature": signature});
        let session: Session = self.0.post("/auth", &body).await?;
        self.0.set_auth_token(Some(&session.token));
        Ok(session)
    }

    /// Nonce, message, signature and `verify` in one call.
    ///
    /// `signer` is a [`PrivateKey`](crate::PrivateKey) or a key held elsewhere. `domain` is the
    /// gateway's host, e.g. `"api.rail0.xyz"`. `chain_id` is 1, or a chain the
    /// gateway has active (422 `siwe_chain_mismatch`).
    pub async fn login(
        &self,
        signer: &impl Signer,
        domain: &str,
        chain_id: u64,
    ) -> Result<Session> {
        let proof = self
            .proof(signer, domain, chain_id, LOGIN_STATEMENT)
            .await?;
        self.verify(&proof.message, &proof.signature).await
    }

    /// The proof `wallets.create` takes, signed with the key OF THE WALLET BEING ADDED.
    ///
    /// It does not sign this client in.
    pub async fn prove_address(
        &self,
        signer: &impl Signer,
        domain: &str,
        chain_id: u64,
    ) -> Result<SiweProof> {
        self.proof(signer, domain, chain_id, WALLET_LINK_STATEMENT)
            .await
    }

    /// Asks for a merchant account. The gateway emails a link to claim it.
    ///
    /// It is sent without this client's session: with an operator's one the same route is an
    /// invite. 404 `unknown_route` where the gateway has sign-ups off.
    pub async fn signup(&self, params: &SignupRequest) -> Result<SignupResult> {
        self.0.post_anonymous("/signup", params).await
    }

    /// Creates the account with the emailed link and a proof by its wallet.
    ///
    /// The wallet is the one the sign-up named (422 `signer_mismatch`). This client then holds the
    /// new session, as after `verify`. A repeat with the same link signs in again.
    pub async fn claim(&self, params: &ClaimRequest) -> Result<Session> {
        let session: Session = self.0.post_anonymous("/claim", params).await?;
        self.0.set_auth_token(Some(&session.token));
        Ok(session)
    }

    /// Nonce, message, signature and `claim` in one call, as `login` does for `verify`.
    ///
    /// `signer` holds the key of the wallet the sign-up named, `token` what follows `#` in the link.
    pub async fn claim_with_key(
        &self,
        signer: &impl Signer,
        domain: &str,
        chain_id: u64,
        token: &str,
        terms_version: &str,
    ) -> Result<Session> {
        let proof = self
            .proof(signer, domain, chain_id, CLAIM_STATEMENT)
            .await?;
        self.claim(&ClaimRequest {
            token: token.into(),
            message: proof.message,
            signature: proof.signature,
            terms_version: terms_version.into(),
        })
        .await
    }

    /// Ends the session of the token this client carries.
    ///
    /// `revoked: false` means that the token is STILL USABLE until it expires.
    pub async fn logout(&self) -> Result<LogoutResult> {
        self.0.post("/auth/logout", &json!({})).await
    }

    /// Revokes a token you hold, whoever's client carries it (RFC 7009).
    ///
    /// No session is needed. An expired or foreign token is accepted too, so the answer does not
    /// tell which tokens are live. On 503 `token_store_unavailable` the token is still usable:
    /// retry.
    pub async fn revoke(&self, token: &str) -> Result<()> {
        let body = json!({"token": token});
        self.0
            .run(reqwest::Method::POST, "/auth/revoke", Some(body))
            .await
    }

    /// Ends EVERY session of an address, this client's included.
    ///
    /// For a key you no longer trust. It takes a fresh proof of the address, not a session.
    pub async fn revoke_all(
        &self,
        signer: &impl Signer,
        domain: &str,
        chain_id: u64,
    ) -> Result<RevokeAllResult> {
        let proof = self
            .proof(signer, domain, chain_id, REVOKE_ALL_STATEMENT)
            .await?;
        self.0.post("/auth/revoke_all", &proof).await
    }

    async fn proof(
        &self,
        signer: &impl Signer,
        domain: &str,
        chain_id: u64,
        statement: &str,
    ) -> Result<SiweProof> {
        let nonce = self.get_nonce().await?;
        let message = build_siwe_message(&SiweMessage {
            domain: domain.split(':').next().unwrap_or(domain), // the gateway matches the host alone
            address: &signer_address(signer)?,
            uri: &format!("http://{domain}"),
            chain_id,
            nonce: &nonce.nonce,
            statement,
            issued_at: None,
        });
        let signature = sign_with(signer, &personal_digest(&message))
            .await?
            .to_hex();
        Ok(SiweProof { message, signature })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn dates() {
        for (secs, want) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_399, "2000-02-28T23:59:59Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (1_798_761_599, "2026-12-31T23:59:59Z"),
            (1_835_395_200, "2028-02-29T00:00:00Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
        ] {
            assert_eq!(iso8601(UNIX_EPOCH + Duration::from_secs(secs)), want);
        }
    }
}
