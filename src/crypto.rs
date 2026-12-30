//! Hex, integers, Keccak-256 and secp256k1 primitives shared by the signers and the checks.

use std::fmt;
use std::str::FromStr;

use k256::ecdsa::{RecoveryId, SigningKey, VerifyingKey};
use sha3::{Digest, Keccak256};

use crate::error::{invalid, Rail0Error, Result};

/// A secp256k1 private key. Never printed, and wiped from memory when dropped.
///
/// ```
/// let key: rail0::PrivateKey =
///     "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80".parse()?;
/// assert_eq!(key.address(), "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
/// # Ok::<(), rail0::Rail0Error>(())
/// ```
#[derive(Clone)]
pub struct PrivateKey(SigningKey);

impl PrivateKey {
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self> {
        SigningKey::from_slice(bytes)
            .map(Self)
            .map_err(|_| Rail0Error::InvalidInput("not a secp256k1 private key".into()))
    }

    /// The EIP-55 checksummed address the key signs as.
    pub fn address(&self) -> String {
        address_of(self.0.verifying_key())
    }

    /// Signs a 32-byte digest: deterministic (RFC 6979), low s.
    pub(crate) fn sign_digest(&self, digest: &[u8; 32]) -> Result<Signature> {
        let (signature, recovery) = self
            .0
            .sign_prehash_recoverable(digest)
            .map_err(|e| Rail0Error::InvalidInput(format!("signing failed: {e}")))?;
        Ok(Signature::new(&signature, recovery))
    }
}

impl FromStr for PrivateKey {
    type Err = Rail0Error;

    /// Exactly 64 hex digits, with or without `0x`. Nothing is trimmed or padded: a key that needs
    /// it is a mistyped one, and would sign as another address.
    fn from_str(text: &str) -> Result<Self> {
        // The message never quotes the text: it may be a mistyped key.
        let mut bytes = [0; 32];
        match hex::decode_to_slice(text.strip_prefix("0x").unwrap_or(text), &mut bytes) {
            Ok(()) => Self::from_bytes(&bytes),
            Err(_) => invalid("a private key is 32 bytes of hex"),
        }
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PrivateKey({})", self.address())
    }
}

/// A recoverable secp256k1 signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signature {
    /// 27 or 28.
    pub v: u8,
    pub r: [u8; 32],
    pub s: [u8; 32],
}

impl Signature {
    pub(crate) fn new(signature: &k256::ecdsa::Signature, recovery: RecoveryId) -> Self {
        let (r, s) = signature.split_bytes();
        Self {
            v: recovery.to_byte() + 27,
            r: r.into(),
            s: s.into(),
        }
    }

    /// The 65-byte `0x` r ‖ s ‖ v string that `payments.sign` and the refund prepare take.
    pub fn to_hex(&self) -> String {
        format!(
            "0x{}{}{:02x}",
            hex::encode(self.r),
            hex::encode(self.s),
            self.v
        )
    }
}

/// EIP-191 personal_sign. Returns the 65-byte signature as 0x hex.
pub fn personal_sign(key: &PrivateKey, message: &str) -> Result<String> {
    Ok(key.sign_digest(&personal_digest(message))?.to_hex())
}

pub(crate) fn personal_digest(message: &str) -> [u8; 32] {
    let prefixed = format!("\x19Ethereum Signed Message:\n{}{message}", message.len());
    keccak256(prefixed.as_bytes())
}

pub(crate) fn address_of(key: &VerifyingKey) -> String {
    let public = key.to_encoded_point(false); // 0x04 ‖ X ‖ Y
    checksum_address(&hex::encode(&keccak256(&public.as_bytes()[1..])[12..]))
}

/// The EIP-55 form of an address given as 40 lowercase hex digits.
pub(crate) fn checksum_address(lower: &str) -> String {
    let checksum = hex::encode(keccak256(lower.as_bytes()));
    let mixed =
        lower.chars().zip(checksum.chars()).map(
            |(c, h)| {
                if h >= '8' {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            },
        );
    "0x".chars().chain(mixed).collect()
}

/// Whether the text is 0x and 40 hex digits, any case: the checksum is not enforced.
pub fn is_address(text: &str) -> bool {
    parse_address(text).is_some()
}

pub(crate) fn parse_address(text: &str) -> Option<[u8; 20]> {
    let text = text.trim();
    if !text.starts_with("0x") && !text.starts_with("0X") {
        return None;
    }
    hex_to_bytes(text)?.try_into().ok()
}

pub(crate) fn keccak256(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

/// Trims, lowercases and drops a `0x` / `0X` prefix.
///
/// The one normalization of the crate: the bytes that get signed are the bytes that were checked.
pub(crate) fn strip_hex(text: &str) -> String {
    let lower = text.trim().to_ascii_lowercase();
    lower.strip_prefix("0x").unwrap_or(&lower).to_owned()
}

pub(crate) fn hex_to_bytes(text: &str) -> Option<Vec<u8>> {
    hex::decode(strip_hex(text)).ok()
}

/// A uint256, big-endian. Only what the checks need: parse, compare, print.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub(crate) struct Uint(pub [u8; 32]);

impl Uint {
    pub fn from_decimal(text: &str) -> Option<Self> {
        let text = text.trim();
        if !crate::amounts::is_digits(text) {
            return None;
        }
        let mut out = [0u8; 32];
        for digit in text.bytes() {
            let mut carry = u32::from(digit - b'0');
            for byte in out.iter_mut().rev() {
                carry += u32::from(*byte) * 10;
                *byte = carry as u8;
                carry >>= 8;
            }
            if carry > 0 {
                return None; // over 2^256
            }
        }
        Some(Self(out))
    }

    /// Hex digits, without `0x`.
    pub fn from_hex_digits(digits: &str) -> Option<Self> {
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let significant = digits.trim_start_matches('0');
        if significant.len() > 64 {
            return None;
        }
        let bytes = hex::decode(format!("{significant:0>64}")).ok()?;
        Some(Self(bytes.try_into().ok()?))
    }

    /// The exact product, which can take twice the bytes: it never wraps.
    pub fn product(self, other: Self) -> [u8; 64] {
        let mut out = [0u8; 64];
        for (i, a) in self.0.iter().enumerate().rev() {
            let mut carry = 0u32;
            for (j, b) in other.0.iter().enumerate().rev() {
                carry += u32::from(out[i + j + 1]) + u32::from(*a) * u32::from(*b);
                out[i + j + 1] = carry as u8;
                carry >>= 8;
            }
            out[i] = carry as u8;
        }
        out
    }
}

impl From<u128> for Uint {
    fn from(value: u128) -> Self {
        let mut out = [0; 32];
        out[16..].copy_from_slice(&value.to_be_bytes());
        Self(out)
    }
}

impl fmt::Display for Uint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&decimal(&self.0))
    }
}

/// A big-endian integer of any size, in decimal.
pub(crate) fn decimal(bytes: &[u8]) -> String {
    let mut rest = bytes.to_vec();
    let mut digits = Vec::new();
    while rest.iter().any(|b| *b != 0) {
        let mut remainder = 0u32;
        for byte in &mut rest {
            let current = remainder * 256 + u32::from(*byte);
            *byte = (current / 10) as u8;
            remainder = current % 10;
        }
        digits.push(char::from(b'0' + remainder as u8));
    }
    if digits.is_empty() {
        digits.push('0');
    }
    digits.iter().rev().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uint_round_trips_up_to_its_limit() {
        let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        for text in ["0", "7", "256", "1000000", max] {
            assert_eq!(Uint::from_decimal(text).unwrap().to_string(), text);
        }
        assert_eq!(Uint::from_decimal(max).unwrap().0, [0xff; 32]);
        let over = max.replace("9935", "9936");
        assert_eq!(Uint::from_decimal(&over), None);
        for bad in ["", "-1", "1.0", "0x1", "٣"] {
            assert_eq!(Uint::from_decimal(bad), None, "{bad}");
        }
        assert_eq!(Uint::from_hex_digits("0ff"), Some(Uint::from(255)));
        assert_eq!(Uint::from_hex_digits(&"f".repeat(65)), None);
        assert!(Uint::from(256) > Uint::from(255));
    }

    #[test]
    fn products_are_exact() {
        let product = |a: &str, b: &str| {
            let read = |text| Uint::from_decimal(text).unwrap();
            decimal(&read(a).product(read(b)))
        };
        assert_eq!(product("0", "7"), "0");
        assert_eq!(product("21000", "1000000007"), "21000000147000");
        let max = Uint([0xff; 32]).to_string();
        // (2^256 - 1)^2
        assert_eq!(
            product(&max, &max),
            "13407807929942597099574024998205846127479365820592393377723561443721764030073315392623399665776056285720014482370779510884422601683867654778417822746804225"
        );
    }
}
