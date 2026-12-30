//! Keys held elsewhere: the signer trait, and the check of what a signer answers.

use std::future::Future;

use k256::ecdsa::{RecoveryId, Signature as Ecdsa, VerifyingKey};

use crate::crypto::{address_of, checksum_address, parse_address, PrivateKey, Signature};
use crate::error::{invalid, Rail0Error, Result};

/// What a [`Signer`] fails with: any error converts into it with `?`.
pub type SignerError = Box<dyn std::error::Error + Send + Sync>;

/// A key held elsewhere (a KMS, an HSM, a remote signer), or a [`PrivateKey`].
///
/// The checks run first, so what fails them never reaches the signer, and every signature it
/// returns is checked against `address`.
///
/// ```
/// use rail0::{Signer, SignerError};
/// # struct Client;
/// # impl Client {
/// #     async fn sign(&self, _: &str, _: &[u8]) -> Result<Vec<u8>, std::io::Error> { Ok(vec![]) }
/// # }
///
/// struct Kms {
///     client: Client,
///     key_id: String,
///     address: String,
/// }
///
/// impl Signer for Kms {
///     fn address(&self) -> String {
///         self.address.clone()
///     }
///
///     async fn sign_digest(&self, digest: &[u8; 32]) -> Result<Vec<u8>, SignerError> {
///         Ok(self.client.sign(&self.key_id, digest).await?)
///     }
/// }
/// ```
pub trait Signer: Send + Sync {
    /// The address of the key, any case.
    fn address(&self) -> String;

    /// Signs these 32 bytes AS THEY ARE: they are already hashed.
    ///
    /// Return DER (what a KMS answers), r ‖ s or r ‖ s ‖ v. The recovery id and the low s are worked
    /// out by the SDK.
    fn sign_digest(
        &self,
        digest: &[u8; 32],
    ) -> impl Future<Output = Result<Vec<u8>, SignerError>> + Send;
}

impl Signer for PrivateKey {
    fn address(&self) -> String {
        self.address()
    }

    async fn sign_digest(&self, digest: &[u8; 32]) -> Result<Vec<u8>, SignerError> {
        let signature = self.sign_digest(digest)?;
        Ok([signature.r, signature.s].concat())
    }
}

/// The signer's address, EIP-55 checksummed.
pub(crate) fn signer_address(signer: &impl Signer) -> Result<String> {
    match parse_address(&signer.address()) {
        Some(bytes) => Ok(checksum_address(&hex::encode(bytes))),
        None => invalid("the signer has no valid address"),
    }
}

/// Asks the signer, and makes its answer a low-s recoverable signature of its address.
pub(crate) async fn sign_with(signer: &impl Signer, digest: &[u8; 32]) -> Result<Signature> {
    let address = signer_address(signer)?;
    let raw = signer
        .sign_digest(digest)
        .await
        .map_err(Rail0Error::Signer)?;
    let parsed = match raw.len() {
        64 | 65 => Ecdsa::from_slice(&raw[..64]),
        _ => Ecdsa::from_der(&raw),
    }
    // Without the answer in it: it may be anything.
    .map_err(|_| Rail0Error::Signer("no usable signature: expected DER, r‖s or r‖s‖v".into()))?;
    let signature = parsed.normalize_s().unwrap_or(parsed);
    [false, true]
        .into_iter()
        .map(|odd| RecoveryId::new(odd, false))
        .find(|id| {
            VerifyingKey::recover_from_prehash(digest, &signature, *id)
                .is_ok_and(|key| address_of(&key) == address)
        })
        .map(|id| Signature::new(&signature, id))
        .ok_or_else(|| Rail0Error::Signer(format!("the signature is not one of {address}").into()))
}
